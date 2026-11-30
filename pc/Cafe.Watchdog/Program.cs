using System.Diagnostics;
using System.Runtime.InteropServices;
using System.ServiceProcess;
using System.Text;
using System.Text.RegularExpressions;
using System.Security.Principal;

// Windows service, runs as SYSTEM: customers can neither stop nor kill it. Every second it checks that the PC program
// runs in the signed-in user's session and starts it there if not, so killing the PC program only blinks the screen.
// Reads one line from watchdog.args next to this exe: "<path to Cafe.Agent.exe>" <its arguments>
// (that file must sit in a folder only admins can change, or anyone could make SYSTEM start their program).
if (args.Contains("--test-pipe-probe", StringComparer.OrdinalIgnoreCase))
    Environment.ExitCode = PcProxy.TestPipeProbe();
else if (args.Contains("--test-process-access", StringComparer.OrdinalIgnoreCase))
    Environment.ExitCode = ProcessAccessProbe.Run(args);
else if (args.Contains("--test-set-offline-refresh", StringComparer.OrdinalIgnoreCase))
{
    if (!args.Contains("--test-mode", StringComparer.OrdinalIgnoreCase)
        || Environment.GetEnvironmentVariable("CAFE_TEST_MODE") != "1")
        throw new InvalidOperationException("offline refresh test mode is not enabled");
    var cacheIndex = Array.FindIndex(args, x => x.Equals("--cache-file", StringComparison.OrdinalIgnoreCase));
    var timeIndex = Array.FindIndex(args, x => x.Equals("--server-time", StringComparison.OrdinalIgnoreCase));
    if (cacheIndex < 0 || cacheIndex + 1 >= args.Length || timeIndex < 0 || timeIndex + 1 >= args.Length)
        throw new InvalidOperationException("test cache file and server time are required");
    var serverTime = DateTime.Parse(args[timeIndex + 1], System.Globalization.CultureInfo.InvariantCulture,
        System.Globalization.DateTimeStyles.RoundtripKind);
    new OfflineUnlockStore(args[cacheIndex + 1]).SetLastRefreshServerUtcForTest(serverTime);
}
else if (args.Contains("--test-check-offline-refresh", StringComparer.OrdinalIgnoreCase))
{
    if (!args.Contains("--test-mode", StringComparer.OrdinalIgnoreCase)
        || Environment.GetEnvironmentVariable("CAFE_TEST_MODE") != "1")
        throw new InvalidOperationException("offline refresh test mode is not enabled");
    var cacheIndex = Array.FindIndex(args, x => x.Equals("--cache-file", StringComparison.OrdinalIgnoreCase));
    if (cacheIndex < 0 || cacheIndex + 1 >= args.Length)
        throw new InvalidOperationException("test cache file is required");
    var result = new OfflineUnlockStore(args[cacheIndex + 1]).TryUnlock(
        new OfflineUnlockRequest(Guid.NewGuid().ToString("N"), "", "", 30, "cash", null, null));
    Console.WriteLine(result.Error ?? "offline unlock was not refused");
    Environment.ExitCode = result.Error is null ? 1 : 0;
}
else if (args.Length >= 2 && args[0] is "--wifi-networks" or "--wifi-apply" or "--wifi-off")
{
    // installer only (wifi.ps1, as admin): args[1] is the keys folder; --wifi-apply takes the cafe's network names after it
    Console.OutputEncoding = System.Text.Encoding.UTF8;
    Environment.ExitCode = args[0] switch
    {
        "--wifi-networks" => Wifi.Networks(),
        "--wifi-apply" => Wifi.Apply(args[1], args[2..]),
        _ => Wifi.Off(args[1]),
    };
}
else if (args.Contains("--test-pen-drive", StringComparer.OrdinalIgnoreCase))
{
    if (!args.Contains("--test-mode", StringComparer.OrdinalIgnoreCase)
        || Environment.GetEnvironmentVariable("CAFE_TEST_MODE") != "1")
        throw new InvalidOperationException("pen drive test mode is not enabled");
    var keysIndex = Array.FindIndex(args, x => x.Equals("--keys", StringComparison.OrdinalIgnoreCase));
    if (keysIndex < 0 || keysIndex + 1 >= args.Length) throw new InvalidOperationException("test keys folder is required");
    Environment.ExitCode = PenDrives.SelfTest(args[keysIndex + 1]);
}
else if (args.Contains("--test-proxy", StringComparer.OrdinalIgnoreCase))
{
    PcProxy.StartTest(args);
    Thread.Sleep(Timeout.Infinite);
}
else ServiceBase.Run(new WatchdogService());

static class ProcessAccessProbe
{
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr OpenProcess(uint desiredAccess, bool inheritHandle, uint processId);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool CloseHandle(IntPtr handle);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr OpenThread(uint desiredAccess, bool inheritHandle, uint threadId);

    public static int Run(string[] args)
    {
        var index = Array.FindIndex(args, value => value.Equals("--test-process-access", StringComparison.OrdinalIgnoreCase));
        if (index < 0 || index + 1 >= args.Length || !uint.TryParse(args[index + 1], out var processId)) return 2;
        // exit 11 VM_WRITE, 12 CREATE_THREAD, 13 DUP_HANDLE, 14 WRITE_DAC, 15 TERMINATE, 16 VM_READ granted on the program;
        // 17 TERMINATE, 18 SUSPEND_RESUME, 19 SET_CONTEXT granted on any of its threads; 2 unexpected error; 0 all refused
        var rights = new uint[] { 0x0020, 0x0002, 0x0040, 0x00040000, 0x0001, 0x0010 };
        for (var i = 0; i < rights.Length; i++)
        {
            var handle = OpenProcess(rights[i], false, processId);
            var error = Marshal.GetLastWin32Error();
            if (handle != IntPtr.Zero) { CloseHandle(handle); return 11 + i; }
            if (error != 5) return 2;
        }
        var threads = System.Diagnostics.Process.GetProcessById((int)processId).Threads.Cast<System.Diagnostics.ProcessThread>().Select(t => (uint)t.Id).ToList();
        if (threads.Count == 0) return 2;
        var threadRights = new uint[] { 0x0001, 0x0002, 0x0010 };
        for (var i = 0; i < threadRights.Length; i++)
            foreach (var id in threads)
            {
                var handle = OpenThread(threadRights[i], false, id);
                var error = Marshal.GetLastWin32Error();
                if (handle != IntPtr.Zero) { CloseHandle(handle); return 17 + i; }
                if (error is not (5 or 87)) return 2; // 87: the thread ended since the list was made
            }
        return 0;
    }
}

sealed class WatchdogService : ServiceBase
{
    readonly CancellationTokenSource _stop = new();
    public WatchdogService() => ServiceName = "CafeWatchdog";
    protected override void OnStart(string[] args) => new Thread(() => Watchdog.Run(_stop.Token)) { IsBackground = true }.Start();
    protected override void OnStop() => _stop.Cancel();
}

static class Watchdog
{
    // admin-only on an installed PC; not ProgramData\Cafe, where the lock screen (as Customer) writes and could plant files
    static readonly string Logs = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "GamingCafe", "logs");

    public static void Run(CancellationToken stop)
    {
        var argsFile = Path.Combine(AppContext.BaseDirectory, "watchdog.args");
        var path = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "Cafe.Agent.exe"));
        var line = $"\"{path}\"";
        try
        {
            var configured = File.ReadAllText(argsFile).Trim();
            var match = Regex.Match(configured, "^\\\"([^\\\"]+)\\\"");
            if (!match.Success) throw new InvalidOperationException("watchdog.args has no quoted Cafe.Agent.exe path");
            path = Path.GetFullPath(match.Groups[1].Value);
            if (!Path.GetFileName(path).Equals("Cafe.Agent.exe", StringComparison.OrdinalIgnoreCase) || !File.Exists(path))
                throw new InvalidOperationException("watchdog.args must name the installed Cafe.Agent.exe");
            line = configured;
        }
        catch (Exception e) { Log($"ERROR reading watchdog.args: {e.Message}; guarding with the installed Cafe.Agent.exe and retrying the proxy"); }
        var exe = Path.GetFileNameWithoutExtension(path);
        // SYSTEM starts only files in admin-controlled locations.
        foreach (var f in new[] { AppContext.BaseDirectory, argsFile, path })
            if (WritableByNonAdmins(f)) { Log($"REFUSED: {f} can be changed by non-admin accounts; install into Program Files"); return; }
        Log($"v{typeof(Watchdog).Assembly.GetName().Version} watching {exe}");
        var proxyStarted = false;
        var nextProxyAttempt = DateTime.MinValue;
        var setup = Path.Combine(AppContext.BaseDirectory, "setup.flag"); // the installer's setup mode: no lock screen while the owner sets up
        var sid = Wipe.CustomerSid();
        uint? watched = null;
        HashSet<(int, DateTime)> trusted = [];
        string? cleanupReason = null;
        var nextCleanup = DateTime.MinValue;
        int Close() // the Customer's programs, after the lock screen was tampered with
        {
            try { return sid is null ? 0 : Wipe.CloseCustomerPrograms(sid, path, trusted); }
            catch (Exception e) { Log($"could not close the Customer's programs: {e.Message}"); return 0; }
        }
        while (!stop.IsCancellationRequested)
        {
            Process? agent = null;
            try
            {
                if (!proxyStarted && DateTime.UtcNow >= nextProxyAttempt)
                {
                    try
                    {
                        PcProxy.StartFromWatchdogArgs(line, path, stop, Log);
                        proxyStarted = true;
                        Log("PC pipe proxy started");
                    }
                    catch (Exception e)
                    {
                        Log($"PC pipe proxy start failed: {e.Message}; lock screen remains guarded; retrying in 30 seconds");
                        nextProxyAttempt = DateTime.UtcNow.AddSeconds(30);
                    }
                }
                if (Wipe.RequestExists())
                {
                    if (DateTime.UtcNow >= nextCleanup)
                    {
                        string? reason = null;
                        if (!Wipe.PrepareRequest(out var requestError, out var normalized))
                            reason = $"cleanup request path could not be made safe (error code {requestError})";
                        else
                        {
                            if (normalized) Log("unsafe cleanup request object removed without following it");
                            if (!Wipe.ServerHasNoSession(out var serverError))
                                reason = serverError == 0 ? "cleanup deferred (session active)" : $"cleanup deferred (server error code {serverError})";
                            else if (sid is null)
                                reason = "cleanup failed (error code 2)";
                            else
                            {
                                try
                                {
                                    var testMode = File.Exists(Path.Combine(AppContext.BaseDirectory, "test-wipe-mode.flag"));
                                    Tamper.CleanupRan();
                                    GameSaveSync.FinishVisit(); // the saves leave the Customer's folder before it is reset
                                    var report = Wipe.Run(sid, path, trusted, testMode);
                                    File.Delete(Wipe.Request); // only a completed reset releases the lock screen
                                    Log($"cleanup complete: {report}");
                                    cleanupReason = null;
                                    nextCleanup = DateTime.MinValue;
                                    watched = null; // the Windows session may have logged off and signed back in with the same id
                                    trusted = [];
                                }
                                catch (Exception e)
                                {
                                    reason = $"cleanup failed (error code {Wipe.ErrorCode(e)})";
                                    watched = null;
                                    trusted = [];
                                }
                            }
                        }
                        if (reason is not null)
                        {
                            if (reason != cleanupReason) Log(reason);
                            cleanupReason = reason;
                            // A server error may be transient (for example, while its listener is restarting).
                            // Retry it promptly; an active session or local cleanup failure keeps the 30-second backoff.
                            nextCleanup = DateTime.UtcNow.AddSeconds(reason.StartsWith("cleanup deferred (server error", StringComparison.Ordinal) ? 5 : 30);
                            if (reason.StartsWith("cleanup failed", StringComparison.Ordinal))
                                try { File.SetCreationTimeUtc(Wipe.Request, DateTime.UtcNow.AddMinutes(-3)); } catch { }
                        }
                    }
                }
                else
                {
                    cleanupReason = null;
                    nextCleanup = DateTime.MinValue;
                }
                // match the full path, not just the name: a customer's renamed copy of some other program must not count
                if (!File.Exists(setup) && ActiveSession() is uint s && (agent = Process.GetProcessesByName(exe).FirstOrDefault(p => p.SessionId == s && Native.PathOf(p) == path)) is null)
                {
                    if (s != watched) { (watched, trusted) = (s, sid is null ? [] : Wipe.Trusted(sid)); Log($"session {s}: {trusted.Count} Windows programs kept at logout"); }
                    // An end while this loop was busy elsewhere, not waiting on the program below, shows up only as no program
                    // running: count it now (it was missed in 1 of 30 runs of the 3-ends test, run 46124094235).
                    if (PcProxy.WatchedAgent != 0) Tamper.Ended((int)PcProxy.WatchedAgent, false, Close, Log);
                    var pid = Start(s, line);
                    Log(pid is not null ? $"started {exe} in session {s} (pid {pid})" : $"could not start {exe} in session {s}: error {Marshal.GetLastWin32Error()}");
                    if (pid is int started) agent = Process.GetProcessById(started);
                }
                PcProxy.WatchedAgent = (uint)(agent?.Id ?? 0);
                Tamper.Look(proxyStarted ? agent : null, Close, Log); // without the pipe the program cannot report
            }
            catch (Exception e) { Log($"ERROR {e.Message}"); } // the loop must never die
            // Wake when the lock screen program ends, not up to a second later: that wait was most of the time the screen
            // stayed open after a kill (measured). Still at most one start a second, for a program that dies at its start.
            var pause = 1000.0;
            try
            {
                using (agent)
                    if (agent is not null)
                    {
                        var born = agent.StartTime;
                        var ended = agent.WaitForExit(1000);
                        pause = ended ? 1000 - (DateTime.Now - born).TotalMilliseconds : 0;
                        if (ended) Tamper.Ended(agent.Id, File.Exists(setup), Close, Log);
                    }
            }
            catch (Exception e) when (e is InvalidOperationException or System.ComponentModel.Win32Exception) { } // it ended before it could be looked at
            if (pause > 0) stop.WaitHandle.WaitOne((int)pause);
        }
        Log("stopped");
    }

    internal static bool WritableByNonAdmins(string file)
    {
        var acl = Directory.Exists(file)
            ? (System.Security.AccessControl.FileSystemSecurity)new DirectoryInfo(file).GetAccessControl()
            : File.Exists(file)
                ? new FileInfo(file).GetAccessControl()
                : new DirectoryInfo(Path.GetDirectoryName(Path.GetFullPath(file))!).GetAccessControl();
        var anyone = new[] { "S-1-1-0", "S-1-5-11", "S-1-5-32-545", "S-1-5-4", Wipe.CustomerSid() }; // Everyone, Authenticated Users, Users, Interactive, Customer
        // Write = write data/append/attributes only; "Modify" is not used because it also contains read and run
        const System.Security.AccessControl.FileSystemRights write = System.Security.AccessControl.FileSystemRights.Write
            | System.Security.AccessControl.FileSystemRights.Delete | System.Security.AccessControl.FileSystemRights.ChangePermissions | System.Security.AccessControl.FileSystemRights.TakeOwnership;
        return acl.GetAccessRules(true, true, typeof(System.Security.Principal.SecurityIdentifier))
            .Cast<System.Security.AccessControl.FileSystemAccessRule>()
            .Any(r => r.AccessControlType == System.Security.AccessControl.AccessControlType.Allow && anyone.Contains(r.IdentityReference.Value) && (r.FileSystemRights & write) != 0);
    }

    static void Log(string line)
    {
        try { Directory.CreateDirectory(Logs); File.AppendAllText(Path.Combine(Logs, $"watchdog-{DateTime.Now:yyyyMMdd}.log"), $"{DateTime.Now:HH:mm:ss} {line}{Environment.NewLine}"); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
    }

    // the session someone is signed in to and using (console or remote); null at the Windows sign-in screen
    internal static uint? ActiveSession()
    {
        if (!WTSEnumerateSessions(IntPtr.Zero, 0, 1, out var list, out var count)) return null;
        try
        {
            var size = Marshal.SizeOf<SessionInfo>();
            for (var i = 0; i < count; i++)
                if (Marshal.PtrToStructure<SessionInfo>(list + i * size) is { State: 0 /*active*/, SessionId: > 0 } si) return si.SessionId;
            return null;
        }
        finally { WTSFreeMemory(list); }
    }

    // start the program as the signed-in user, on their desktop, with their environment
    static int? Start(uint session, string commandLine)
    {
        if (!WTSQueryUserToken(session, out var user)) return null;
        IntPtr primary = IntPtr.Zero, env = IntPtr.Zero;
        try
        {
            if (!DuplicateTokenEx(user, 0x02000000 /*MAXIMUM_ALLOWED*/, IntPtr.Zero, 2 /*impersonation*/, 1 /*primary*/, out primary)) return null;
            CreateEnvironmentBlock(out env, primary, false);
            var si = new StartupInfo { cb = Marshal.SizeOf<StartupInfo>(), lpDesktop = @"winsta0\default" };
            if (!CreateProcessAsUser(primary, null, new StringBuilder(commandLine), IntPtr.Zero, IntPtr.Zero, false, 0x400 /*UNICODE_ENVIRONMENT*/, env, null, ref si, out var pi)) return null;
            Native.CloseHandle(pi.hThread); Native.CloseHandle(pi.hProcess);
            return pi.dwProcessId;
        }
        finally
        {
            if (env != IntPtr.Zero) DestroyEnvironmentBlock(env);
            if (primary != IntPtr.Zero) Native.CloseHandle(primary);
            Native.CloseHandle(user);
        }
    }

    [StructLayout(LayoutKind.Sequential)] struct SessionInfo { public uint SessionId; public IntPtr WinStationName; public int State; }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct StartupInfo
    {
        public int cb; public string? lpReserved, lpDesktop, lpTitle;
        public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
        public short wShowWindow, cbReserved2; public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
    }
    [StructLayout(LayoutKind.Sequential)] struct ProcessInfo { public IntPtr hProcess, hThread; public int dwProcessId, dwThreadId; }

    [DllImport("wtsapi32.dll", SetLastError = true)] static extern bool WTSEnumerateSessions(IntPtr server, int reserved, int version, out IntPtr list, out int count);
    [DllImport("wtsapi32.dll")] static extern void WTSFreeMemory(IntPtr memory);
    [DllImport("wtsapi32.dll", SetLastError = true)] static extern bool WTSQueryUserToken(uint session, out IntPtr token);
    [DllImport("advapi32.dll", SetLastError = true)] static extern bool DuplicateTokenEx(IntPtr token, uint access, IntPtr attributes, int level, int type, out IntPtr copy);
    [DllImport("userenv.dll", SetLastError = true)] static extern bool CreateEnvironmentBlock(out IntPtr env, IntPtr token, bool inherit);
    [DllImport("userenv.dll")] static extern bool DestroyEnvironmentBlock(IntPtr env);
    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern bool CreateProcessAsUser(IntPtr token, string? app, StringBuilder cmd, IntPtr pa, IntPtr ta, bool inherit, uint flags, IntPtr env, string? dir, ref StartupInfo si, out ProcessInfo pi);
}

static class Native
{
    // full path of a running program; works for 32-bit, 64-bit and emulated programs, null if it exited or is protected
    public static string? PathOf(Process p)
    {
        var h = OpenProcess(0x1000 /*QUERY_LIMITED_INFORMATION*/, false, p.Id);
        if (h == IntPtr.Zero) return null;
        try { var sb = new StringBuilder(1024); var n = sb.Capacity; return QueryFullProcessImageName(h, 0, sb, ref n) ? Path.GetFullPath(sb.ToString()) : null; }
        finally { CloseHandle(h); }
    }

    [DllImport("kernel32.dll", SetLastError = true)] public static extern IntPtr OpenProcess(int access, bool inherit, int pid);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool QueryFullProcessImageName(IntPtr h, int flags, StringBuilder name, ref int size);
    [DllImport("kernel32.dll")] public static extern bool CloseHandle(IntPtr h);
}
