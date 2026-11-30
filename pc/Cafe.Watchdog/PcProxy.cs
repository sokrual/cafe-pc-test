using System.IO.Pipes;
using System.Net.Http.Json;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;

static class PcProxy
{
    const uint PipeAccessDuplex = 0x00000003, FileFlagOverlapped = 0x40000000;
    const uint PipeTypeByte = 0, PipeWait = 0, PipeRejectRemoteClients = 0x00000008;
    const int MaxRequestBytes = 65536;
    static string? _testSavesProfile, _testGames; // UI tests: a folder standing in for the Customer's, and one for games
    static volatile HttpClient? _http;   // replaced when the counter PC is found at a new address (FindCounter)
    static bool? _setupTold;   // what the counter was last told about setup mode; nothing yet after a start
    static string _pin = "", _token = "", _bind = "";
    static string? _agentPath;
    static Action<string> _log = message => Console.Error.WriteLine(message);
    static int _refusalLogged;
    static OfflineUnlockStore? _offline;
    static string? _actionQueuePath;
    static string? _timeLockSettingPath;
    static string _keysDirectory = "";
    static readonly object ActionQueueGate = new();
    static readonly object TimeLockSettingGate = new();
    static string? _lastTimeLockRefreshError;
    static int _syncingActions;
    static DateTime _lastOfflineRefresh = DateTime.MinValue;
    sealed record Request(string Method, string Path, string? Body);
    sealed record Response(int Status, string Content);
    sealed record ActionRequest(string Path);
    sealed record QueuedAction(string Id, string Path, DateTime CreatedUtc);
    [StructLayout(LayoutKind.Sequential)]
    struct DataBlob { public int Length; public IntPtr Data; }
    [StructLayout(LayoutKind.Sequential)]
    struct SecurityAttributes { public int Length; public IntPtr Descriptor; [MarshalAs(UnmanagedType.Bool)] public bool Inherit; }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool ConvertStringSecurityDescriptorToSecurityDescriptor(string sddl, uint revision, out IntPtr descriptor, out uint size);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern IntPtr CreateNamedPipe(string name, uint openMode, uint pipeMode, uint maxInstances, uint outBuffer, uint inBuffer, uint timeout, ref SecurityAttributes attributes);
    [DllImport("kernel32.dll")] static extern IntPtr LocalFree(IntPtr memory);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe, out uint clientProcessId);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr OpenProcess(uint access, bool inherit, uint processId);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool QueryFullProcessImageName(IntPtr process, uint flags, StringBuilder name, ref int size);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool CloseHandle(IntPtr handle);

    static string? Option(string[] args, string name)
    {
        var i = Array.IndexOf(args, name);
        return i >= 0 && i + 1 < args.Length ? args[i + 1] : null;
    }

    public static int TestPipeProbe()
    {
        try
        {
            using var pipe = new NamedPipeClientStream(".", "CafePc", PipeDirection.InOut);
            try { pipe.Connect(3000); }
            catch (TimeoutException) { return 2; } // no listening pipe
            catch (IOException) { return 0; } // the server accepted and immediately refused this process
            try
            {
                using var writer = new StreamWriter(pipe, new UTF8Encoding(false), 1024, true) { AutoFlush = true };
                writer.WriteLine("{\"Method\":\"GET\",\"Path\":\"/pc/state\",\"Body\":null}");
                using var reader = new StreamReader(pipe, Encoding.UTF8, false, 1024, true);
                return reader.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(3)).GetAwaiter().GetResult() is null ? 0 : 1;
            }
            catch (IOException) { return 0; } // the server rejected this executable and closed its pipe
        }
        catch (Exception e)
        {
            Console.Error.WriteLine("pipe probe could not connect: " + e.Message);
            return 2;
        }
    }

    public static void StartTest(string[] args)
    {
        var sid = Option(args, "--pipe-sid") ?? WindowsIdentity.GetCurrent().User!.Value;
        (_testSavesProfile, _testGames) = (Option(args, "--test-saves-profile"), Option(args, "--test-game-folder"));
        Start(Option(args, "--server") ?? throw new InvalidOperationException("test server URL missing"),
            Option(args, "--token-file") ?? throw new InvalidOperationException("test token file missing"),
            Option(args, "--pin-file") ?? throw new InvalidOperationException("test pin file missing"),
            sid,
            Option(args, "--agent-path") ?? throw new InvalidOperationException("test Cafe.Agent.exe path missing"),
            CancellationToken.None,
            message => Console.Error.WriteLine(message), allowPlainTextToken: true);
    }

    public static void StartFromWatchdogArgs(string line, string agentPath, CancellationToken stop, Action<string> log)
    {
        var server = Regex.Match(line, @"--server\s+(https://[^\s""]+)");
        if (!server.Success) throw new InvalidOperationException("watchdog server URL is missing or invalid");
        string? FileOption(string name)
        {
            var m = Regex.Match(line, Regex.Escape(name) + @"\s+(?:""([^""]+)""|(\S+))");
            return m.Success ? (m.Groups[1].Success ? m.Groups[1].Value : m.Groups[2].Value) : null;
        }
        var data = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "GamingCafe", "keys");
        var token = FileOption("--token-file") ?? Path.Combine(data, "pc.token");
        var pin = FileOption("--pin-file") ?? Path.Combine(data, "server.pin");
        var sid = FileOption("--pipe-sid") ?? Wipe.CustomerSid()
            ?? throw new InvalidOperationException("Customer account is missing; refusing to open the PC pipe");
        Start(server.Groups[1].Value, token, pin, sid, agentPath, stop, log);
    }

    static void Start(string server, string tokenFile, string pinFile, string clientSid, string agentPath, CancellationToken stop, Action<string> log, bool allowPlainTextToken = false)
    {
        if (_http is not null) throw new InvalidOperationException("PC proxy already started");
        var serverUri = new Uri(server, UriKind.Absolute);
        if (serverUri.Scheme != Uri.UriSchemeHttps) throw new InvalidOperationException("PC server must use HTTPS");
        var pin = File.ReadAllText(pinFile).Trim();
        var token = ReadToken(tokenFile, allowPlainTextToken);
        if (pin.Length != 64 || !Regex.IsMatch(pin, @"\A[0-9a-fA-F]{64}\z")) throw new InvalidOperationException("certificate pin is missing or invalid");
        if (string.IsNullOrWhiteSpace(token)) throw new InvalidOperationException("PC token is missing or empty");

        // Build the HTTP client and first listening pipe before publishing the proxy as started.
        // Missing keys, an invalid header, or a pipe/ACL failure must leave _http null for a clean retry.
        HttpClient? client = null;
        NamedPipeServerStream? firstPipe = null;
        try
        {
            var keysDirectory = Path.GetDirectoryName(Path.GetFullPath(tokenFile))!;
            _pin = pin; _token = token; _bind = ReadOrMakeBind(Path.Combine(keysDirectory, "pc.bind"));
            client = NewClient(serverUri);
            var resolvedAgentPath = Path.GetFullPath(agentPath);
            _offline = new OfflineUnlockStore(Path.Combine(keysDirectory, "offline-unlock.bin"));
            _actionQueuePath = Path.Combine(keysDirectory, "pending-actions.json");
            _timeLockSettingPath = Path.Combine(keysDirectory, "time-lock-setting.json");
            PenDrives.Init(keysDirectory);
            _keysDirectory = keysDirectory;
            if (!File.Exists(_timeLockSettingPath)) WriteTimeLockSetting(false);
            firstPipe = NewPipe(clientSid); // proves the protected listener can actually be created
            _agentPath = resolvedAgentPath;
            _log = log;
            _http = client;
            var listeningPipe = firstPipe;
            firstPipe = null;
            try { _ = Task.Run(() => Listen(clientSid, stop, listeningPipe), CancellationToken.None); }
            catch
            {
                _http = null;
                _agentPath = null;
                listeningPipe.Dispose();
                throw;
            }
            client = null; // ownership transferred to _http
            GameSaveSync.Start(() => _http, NewClient, keysDirectory, _testSavesProfile is null ? clientSid : null, _testSavesProfile, _testGames, log);
            _ = Task.Run(async () =>
            {
                var nextOfflineRefresh = DateTime.MinValue;
                while (!stop.IsCancellationRequested)
                {
                    try
                    {
                        RefreshTimeLockSetting();
                        if (DateTime.UtcNow >= nextOfflineRefresh)
                        {
                            RefreshOfflineUnlockData();
                            SyncOfflineSales();
                            GameSaveSync.SendParked();
                            nextOfflineRefresh = DateTime.UtcNow.AddSeconds(30);
                        }
                        if (_offline?.PendingSales().Count == 0) SyncQueuedActions();
                        if (_http is HttpClient http) { PenDrives.Check(http, _log); Wifi.Check(_keysDirectory, http, _log); }
                    }
                    catch (Exception e) { _log("background sync error: " + e.Message); }
                    try   // on its own: the steps above fail while the counter PC is away, which is when this matters
                    {
                        if (_http is HttpClient current && FindCounter.Check(current, NewClient, _log) is HttpClient moved)
                        {
                            _http = moved;   // the old client may still serve a request in flight; left to the GC
                            FindCounter.Save(moved.BaseAddress!, current.BaseAddress!, Path.GetDirectoryName(_keysDirectory)!, _log);
                        }
                    }
                    catch (Exception e) { _log("counter search error: " + e.Message); }
                    try   // setup mode restarts the PC and nobody can play: the counter pauses a customer's time until it is over
                    {
                        var inSetup = File.Exists(Path.Combine(AppContext.BaseDirectory, "setup.flag"));
                        if (inSetup != _setupTold && _http is HttpClient counter)
                        {
                            using var told = counter.PostAsync("/pc/setup-mode?on=" + (inSetup ? "true" : "false"), null).GetAwaiter().GetResult();
                            // 404: a counter PC on a build from before this, which pauses nothing
                            if (told.IsSuccessStatusCode || told.StatusCode == System.Net.HttpStatusCode.NotFound)
                            {
                                _setupTold = inSetup;
                                _log($"told the counter: setup mode {(inSetup ? "on" : "off")} (answer {(int)told.StatusCode})");
                            }
                        }
                    }
                    catch (Exception e) when (e is HttpRequestException or TaskCanceledException) { }   // the counter is away: told in 5 s
                    try { if (_http is HttpClient now) FindUpdate.Check(now, NewClient, Path.GetDirectoryName(_keysDirectory)!, _log); }
                    catch (Exception e) { _log("update check error: " + e.Message); }
                    try { await Task.Delay(TimeSpan.FromSeconds(5), stop); }
                    catch (OperationCanceledException) { break; }
                }
            }, CancellationToken.None);
        }
        catch
        {
            firstPipe?.Dispose();
            client?.Dispose();
            throw;
        }
    }

    /// The only way this PC talks to the counter: its pinned certificate (server.pin) and this PC's key.
    static HttpClient NewClient(Uri server)
    {
        var handler = new HttpClientHandler
        {
            ServerCertificateCustomValidationCallback = (_, cert, _, _) =>
                cert is not null && Convert.ToHexString(SHA256.HashData(cert.RawData)).Equals(_pin, StringComparison.OrdinalIgnoreCase)
        };
        var client = new HttpClient(handler) { BaseAddress = server, Timeout = TimeSpan.FromSeconds(10) };
        client.DefaultRequestHeaders.Add("X-Pc-Token", _token);
        client.DefaultRequestHeaders.Add("X-Pc-Bind", _bind);
        return client;
    }

    static void WriteTimeLockSetting(bool enabled)
    {
        var path = _timeLockSettingPath ?? throw new InvalidOperationException("time-lock setting is not initialized");
        var temp = path + ".new";
        var bytes = JsonSerializer.SerializeToUtf8Bytes(new { lockWhenTimeRunsOut = enabled });
        using (var stream = new FileStream(temp, FileMode.Create, FileAccess.Write, FileShare.None))
        {
            stream.Write(bytes);
            stream.Flush(true);
        }
        ReplaceDurably(temp, path);
    }

    static string ReadTimeLockSetting() => File.ReadAllText(
        _timeLockSettingPath ?? throw new InvalidOperationException("time-lock setting is not initialized"));

    static void RememberTimeLockSetting(string content)
    {
        try
        {
            using var document = JsonDocument.Parse(content);
            if (!document.RootElement.TryGetProperty("lockWhenTimeRunsOut", out var value)
                || value.ValueKind is not (JsonValueKind.True or JsonValueKind.False)) return;
            var enabled = value.GetBoolean();
            lock (TimeLockSettingGate)
            {
                try
                {
                    using var current = JsonDocument.Parse(ReadTimeLockSetting());
                    if (current.RootElement.TryGetProperty("lockWhenTimeRunsOut", out var saved)
                        && saved.ValueKind is JsonValueKind.True or JsonValueKind.False
                        && saved.GetBoolean() == enabled) return;
                }
                catch (Exception e) when (e is IOException or JsonException) { }
                WriteTimeLockSetting(enabled);
                _log($"time-lock setting saved: {enabled} at {DateTimeOffset.UtcNow:O}");
            }
        }
        catch (JsonException) { }
    }

    static void RefreshTimeLockSetting()
    {
        try
        {
            var client = _http ?? throw new InvalidOperationException("PC proxy is not initialized");
            using var response = client.GetAsync("/pc/state").GetAwaiter().GetResult();
            response.EnsureSuccessStatusCode();
            RememberTimeLockSetting(response.Content.ReadAsStringAsync().GetAwaiter().GetResult());
            _lastTimeLockRefreshError = null;
        }
        catch (Exception e) when (e is HttpRequestException or TaskCanceledException or IOException or InvalidOperationException)
        {
            if (_lastTimeLockRefreshError != e.Message)
            {
                _lastTimeLockRefreshError = e.Message;
                _log("time-lock setting refresh deferred: " + e.Message);
            }
        }
    }

    static readonly object RefreshGate = new();
    static long _refreshesStarted, _refreshSaved;
    public static void RefreshOfflineUnlockData()
    {
        var mine = Interlocked.Increment(ref _refreshesStarted);
        try
        {
            var client = _http ?? throw new InvalidOperationException("PC proxy is not initialized");
            using var response = client.GetAsync("/pc/offline-unlock-data").GetAwaiter().GetResult();
            response.EnsureSuccessStatusCode();
            var data = response.Content.ReadAsStringAsync().GetAwaiter().GetResult();
            lock (RefreshGate) // refreshes overlap; one started earlier must not replace data from one started later
            {
                if (mine < _refreshSaved) return;
                _offline?.UpdateFromServer(data);
                _refreshSaved = mine;
            }
        }
        catch (Exception e) when (e is HttpRequestException or TaskCanceledException or IOException or InvalidOperationException)
        { _log("offline unlock data refresh deferred: " + e.Message); }
    }

    public static void SyncOfflineSales()
    {
        var client = _http;
        var store = _offline;
        if (client is null || store is null) return;
        foreach (var sale in store.PendingSales())
        {
            try
            {
                using var request = new HttpRequestMessage(HttpMethod.Post, "/pc/offline-sales")
                { Content = JsonContent.Create(sale) };
                using var response = client.Send(request);
                if (response.IsSuccessStatusCode || (int)response.StatusCode is 400 or 409)
                {
                    store.RemovePending(sale.SaleId);
                    _log($"offline sale {sale.SaleId} reconciled: {(int)response.StatusCode}");
                    continue;
                }
                break;
            }
            catch (Exception e) when (e is HttpRequestException or TaskCanceledException or IOException)
            { _log("offline sale sync deferred: " + e.Message); break; }
        }
    }

    /// A secret this PC makes for itself once and keeps machine-protected next to its key. The counter ties the PC key
    /// to it on first use, so a copy of the key file (spare key, lost pen drive) does not work from another device.
    /// Losing this file means the counter refuses the PC: remove the PC on the counter screen and add it again.
    static string ReadOrMakeBind(string path)
    {
        if (File.Exists(path)) return Encoding.UTF8.GetString(UnprotectToken(File.ReadAllBytes(path)));
        var bind = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
        var temp = path + ".new";
        using (var stream = new FileStream(temp, FileMode.Create, FileAccess.Write, FileShare.None))
        {
            stream.Write(OfflineUnlockStore.Protect(Encoding.UTF8.GetBytes(bind)));
            stream.Flush(true);
        }
        ReplaceDurably(temp, path);
        return bind;
    }

    static string ReadToken(string path, bool allowPlainText)
    {
        var bytes = File.ReadAllBytes(path);
        try { return Encoding.UTF8.GetString(UnprotectToken(bytes)).Trim(); }
        catch (System.ComponentModel.Win32Exception) when (allowPlainText) { return Encoding.UTF8.GetString(bytes).Trim(); }
    }

    static byte[] UnprotectToken(byte[] protectedBytes)
    {
        var handle = GCHandle.Alloc(protectedBytes, GCHandleType.Pinned);
        try
        {
            var input = new DataBlob { Length = protectedBytes.Length, Data = handle.AddrOfPinnedObject() };
            if (!CryptUnprotectData(ref input, out var description, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, 0, out var output))
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
            if (description != IntPtr.Zero) LocalFree(description);
            try { var clear = new byte[output.Length]; Marshal.Copy(output.Data, clear, 0, clear.Length); return clear; }
            finally { LocalFree(output.Data); }
        }
        finally { handle.Free(); }
    }

    static void EnqueueAction(string path)
    {
        lock (ActionQueueGate)
        {
            var actions = ReadActions();
            actions.Add(new QueuedAction(Guid.NewGuid().ToString("N"), path, DateTime.UtcNow));
            WriteActions(actions);
        }
    }

    static List<QueuedAction> ReadActions()
    {
        var path = _actionQueuePath ?? throw new InvalidOperationException("action queue is not initialized");
        if (!File.Exists(path)) return [];
        return JsonSerializer.Deserialize<List<QueuedAction>>(File.ReadAllBytes(path)) ?? [];
    }

    static void WriteActions(List<QueuedAction> actions)
    {
        var path = _actionQueuePath ?? throw new InvalidOperationException("action queue is not initialized");
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        var temp = path + ".new";
        var bytes = JsonSerializer.SerializeToUtf8Bytes(actions);
        using (var stream = new FileStream(temp, FileMode.Create, FileAccess.Write, FileShare.None))
        {
            stream.Write(bytes);
            stream.Flush(true);
        }
        ReplaceDurably(temp, path);
    }

    public static void SyncQueuedActions()
    {
        if (Interlocked.Exchange(ref _syncingActions, 1) != 0) return;
        try
        {
            var client = _http;
            if (client is null) return;
            while (true)
            {
                QueuedAction? action;
                lock (ActionQueueGate) { action = ReadActions().FirstOrDefault(); }
                if (action is null) return;
                var path = action.Path;
                if (path == "/pc/logout")
                {
                    var ago = Math.Clamp((long)(DateTime.UtcNow - action.CreatedUtc).TotalSeconds, 0, 9_999_999_999L);
                    path += "?ago=" + ago.ToString(System.Globalization.CultureInfo.InvariantCulture);
                }
                try
                {
                    using var request = new HttpRequestMessage(HttpMethod.Post, path);
                    using var response = client.Send(request);
                    if (!response.IsSuccessStatusCode && (int)response.StatusCode is not (400 or 409))
                    {
                        _log($"queued action sync deferred: {(int)response.StatusCode}");
                        return;
                    }
                    lock (ActionQueueGate)
                    {
                        var actions = ReadActions();
                        actions.RemoveAll(item => item.Id == action.Id);
                        WriteActions(actions);
                    }
                    _log($"queued {action.Path} from {action.CreatedUtc:O} reconciled: {(int)response.StatusCode}");
                }
                catch (Exception e) when (e is HttpRequestException or TaskCanceledException or IOException)
                {
                    _log("queued action sync deferred: " + e.Message);
                    return;
                }
            }
        }
        finally { Interlocked.Exchange(ref _syncingActions, 0); }
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool MoveFileEx(string existingFileName, string newFileName, uint flags);

    public static void ReplaceDurably(string source, string destination)
    {
        if (!MoveFileEx(source, destination, 0x1u | 0x8u))
            throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
    }

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern bool CryptUnprotectData(ref DataBlob input, out IntPtr description, IntPtr entropy, IntPtr reserved,
        IntPtr prompt, uint flags, out DataBlob output);

    public static HttpResponseMessage SendServerJson(string path, object body)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, path) { Content = System.Net.Http.Json.JsonContent.Create(body) };
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(3)); // the watchdog's loop must not wait long
        return (_http ?? throw new InvalidOperationException("PC proxy is not initialized")).Send(request, timeout.Token);
    }

    public static HttpResponseMessage SendServerRequest(HttpMethod method, string path)
    {
        using var request = new HttpRequestMessage(method, path);
        return (_http ?? throw new InvalidOperationException("PC proxy is not initialized")).Send(request);
    }

    static NamedPipeServerStream NewPipe(string clientSid)
    {
        var sddl = "D:P(A;;GA;;;SY)(A;;GRGW;;;" + clientSid + ")";
        if (!ConvertStringSecurityDescriptorToSecurityDescriptor(sddl, 1, out var descriptor, out _))
            throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
        try
        {
            var attributes = new SecurityAttributes { Length = Marshal.SizeOf<SecurityAttributes>(), Descriptor = descriptor };
            var handle = CreateNamedPipe(@"\\.\pipe\CafePc", PipeAccessDuplex | FileFlagOverlapped,
                PipeTypeByte | PipeWait | PipeRejectRemoteClients, 255, 65536, 65536, 0, ref attributes);
            if (handle == new IntPtr(-1)) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
            return new NamedPipeServerStream(PipeDirection.InOut, true, false, new SafePipeHandle(handle, true));
        }
        finally { LocalFree(descriptor); }
    }

    static async Task Listen(string clientSid, CancellationToken stop, NamedPipeServerStream? firstPipe = null)
    {
        while (!stop.IsCancellationRequested)
        {
            NamedPipeServerStream? pipe = null;
            try
            {
                pipe = firstPipe ?? NewPipe(clientSid);
                firstPipe = null;
                await pipe.WaitForConnectionAsync(stop);
                // Transfer this connection to its own handler before creating the next listening instance.
                var accepted = pipe;
                pipe = null;
                _ = Task.Run(() => HandleClient(accepted, stop), CancellationToken.None);
            }
            catch (OperationCanceledException) when (stop.IsCancellationRequested) { pipe?.Dispose(); break; }
            catch (Exception e)
            {
                pipe?.Dispose();
                _log("PC pipe listener: " + e.Message);
                if (stop.IsCancellationRequested) break;
                await Task.Delay(250, stop).ContinueWith(_ => { });
            }
        }
    }

    static async Task HandleClient(NamedPipeServerStream pipe, CancellationToken stop)
    {
        using (pipe)
        {
            try
            {
                if (!IsLockScreenClient(pipe, out var clientPath, out var clientPid))
                {
                    RefuseOnce($"refused named-pipe client process: {clientPath ?? "unavailable"}");
                    return;
                }

                var line = await ReadBoundedLine(pipe, TimeSpan.FromSeconds(2), stop);
                if (line is null) return;
                var request = JsonSerializer.Deserialize<Request>(line);
                using var writer = new StreamWriter(pipe, new UTF8Encoding(false), 4096, true) { AutoFlush = true };
                if (request is { Method: "POST", Path: "/local/alive", Body: not null })
                {
                    // only the lock screen program this watchdog runs: a Customer can start a second copy of the same file
                    var ours = clientPid == WatchedAgent;
                    if (ours && JsonSerializer.Deserialize<AliveReport>(request.Body, new JsonSerializerOptions(JsonSerializerDefaults.Web)) is { } report)
                        Tamper.Alive((int)clientPid, report.Oldest, report.Lost);
                    await writer.WriteLineAsync(JsonSerializer.Serialize(new Response(ours ? 200 : 403, "{}"))).WaitAsync(TimeSpan.FromSeconds(2));
                    return;
                }
                if (request is not null && request.Method == "POST" && request.Path == "/local/queue-action" && request.Body is not null)
                {
                    var action = JsonSerializer.Deserialize<ActionRequest>(request.Body, new JsonSerializerOptions(JsonSerializerDefaults.Web))
                        ?? throw new JsonException("invalid queued action");
                    if (action.Path is not ("/pc/logout" or "/pc/selflock"))
                    {
                        await writer.WriteLineAsync(JsonSerializer.Serialize(new Response(400, ""))).WaitAsync(TimeSpan.FromSeconds(2));
                        return;
                    }
                    EnqueueAction(action.Path);
                    if (action.Path == "/pc/logout") _ = Task.Run(() => PenDrives.EndAccess(_log));
                    _ = Task.Run(() =>
                    {
                        try
                        {
                            SyncOfflineSales();
                            if (_offline?.PendingSales().Count == 0) SyncQueuedActions();
                        }
                        catch (Exception e) { _log("background sync error: " + e.Message); }
                    });
                    await writer.WriteLineAsync(JsonSerializer.Serialize(new Response(200, "{}"))).WaitAsync(TimeSpan.FromSeconds(2));
                    return;
                }
                if (request is not null && request.Method == "GET" && request.Path == "/local/time-lock-setting" && request.Body is null)
                {
                    await writer.WriteLineAsync(JsonSerializer.Serialize(new Response(200, ReadTimeLockSetting()))).WaitAsync(TimeSpan.FromSeconds(2));
                    return;
                }
                if (request is not null && request.Method == "GET" && request.Path == "/local/offline-unlock-info" && request.Body is null)
                {
                    var info = _offline?.InfoJson() ?? "{}";
                    await writer.WriteLineAsync(JsonSerializer.Serialize(new Response(200, info))).WaitAsync(TimeSpan.FromSeconds(2));
                    return;
                }
                if (request is not null && request.Method == "POST" && request.Path == "/local/offline-unlock" && request.Body is not null)
                {
                    var attempt = JsonSerializer.Deserialize<OfflineUnlockRequest>(request.Body, new JsonSerializerOptions(JsonSerializerDefaults.Web))
                        ?? throw new JsonException("invalid offline unlock request");
                    var result = _offline?.TryUnlock(attempt) ?? new OfflineUnlockResult(false, "Offline unlock is not set up on this PC.", null);
                    await writer.WriteLineAsync(JsonSerializer.Serialize(new Response(result.Success ? 200 : 400, JsonSerializer.Serialize(result)))).WaitAsync(TimeSpan.FromSeconds(2));
                    return;
                }
                if (request is null || !Allowed(request))
                {
                    await writer.WriteLineAsync(JsonSerializer.Serialize(new Response(404, ""))).WaitAsync(TimeSpan.FromSeconds(2));
                    return;
                }
                if (request.Path.StartsWith("/pc/logout", StringComparison.Ordinal)) _ = Task.Run(() => PenDrives.EndAccess(_log));
                using var message = new HttpRequestMessage(new HttpMethod(request.Method), request.Path);
                if (request.Body is not null) message.Content = new StringContent(request.Body, Encoding.UTF8, "application/json");
                using var requestTimeout = CancellationTokenSource.CreateLinkedTokenSource(stop);
                requestTimeout.CancelAfter(TimeSpan.FromSeconds(3));
                using var response = await (_http ?? throw new InvalidOperationException("PC proxy is not initialized")).SendAsync(message, requestTimeout.Token);
                var content = await response.Content.ReadAsStringAsync(stop);
                if (response.IsSuccessStatusCode && ((request.Method == "GET" && request.Path == "/pc/state")
                    || (request.Method == "POST" && request.Path == "/pc/login")))
                {
                    RememberTimeLockSetting(content);
                    Tamper.CounterSays(content);
                    GameSaveSync.CounterSays(content);
                }
                if (request.Method == "GET" && request.Path == "/pc/state" && DateTime.UtcNow - _lastOfflineRefresh > TimeSpan.FromSeconds(5))
                {
                    _lastOfflineRefresh = DateTime.UtcNow;
                    _ = Task.Run(RefreshOfflineUnlockData);
                }
                await writer.WriteLineAsync(JsonSerializer.Serialize(new Response((int)response.StatusCode, content))).WaitAsync(TimeSpan.FromSeconds(2));
            }
            catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
            catch (Exception e) when (e is IOException or TimeoutException or JsonException or TaskCanceledException or InvalidOperationException)
            {
                // Each accepted client has its own handler; a stalled or malformed client cannot stop the listener.
                _log("PC pipe request ended: " + e.Message);
            }
            catch (Exception e) { _log("PC pipe request failed: " + e.Message); }
        }
    }

    static async Task<string?> ReadBoundedLine(Stream stream, TimeSpan timeout, CancellationToken stop)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(stop);
        limit.CancelAfter(timeout);
        using var data = new MemoryStream();
        var buffer = new byte[4096];
        while (data.Length <= MaxRequestBytes)
        {
            var read = await stream.ReadAsync(buffer.AsMemory(), limit.Token);
            if (read == 0) return null;
            var newline = Array.IndexOf(buffer, (byte)'\n', 0, read);
            var count = newline >= 0 ? newline : read;
            if (data.Length + count > MaxRequestBytes) throw new InvalidDataException("pipe request exceeds 64 KB");
            data.Write(buffer, 0, count);
            if (newline >= 0)
            {
                if (newline != read - 1) throw new InvalidDataException("pipe request contains data after its line terminator");
                var line = new UTF8Encoding(false, true).GetString(data.ToArray());
                return line.EndsWith("\r", StringComparison.Ordinal) ? line[..^1] : line;
            }
        }
        throw new InvalidDataException("pipe request exceeds 64 KB");
    }

    public static volatile uint WatchedAgent; // set by the watchdog's loop
    sealed record AliveReport(long Oldest, int Lost);

    static bool IsLockScreenClient(NamedPipeServerStream pipe, out string? clientPath, out uint pid)
    {
        clientPath = null;
        if (!GetNamedPipeClientProcessId(pipe.SafePipeHandle, out pid)) return false;
        var process = OpenProcess(0x1000 /*PROCESS_QUERY_LIMITED_INFORMATION*/, false, pid);
        if (process == IntPtr.Zero) return false;
        try
        {
            var name = new StringBuilder(1024);
            var size = name.Capacity;
            if (!QueryFullProcessImageName(process, 0, name, ref size)) return false;
            clientPath = Path.GetFullPath(name.ToString());
            return string.Equals(clientPath, _agentPath, StringComparison.OrdinalIgnoreCase);
        }
        finally { CloseHandle(process); }
    }

    static void RefuseOnce(string message)
    {
        if (Interlocked.Exchange(ref _refusalLogged, 1) == 0) _log(message);
    }

    static bool Allowed(Request r)
    {
        if (r.Method == "GET") return r.Path == "/pc/state" && r.Body is null;
        if (r.Method != "POST") return false;
        if (r.Path == "/pc/login") return r.Body is not null;
        if (r.Path == "/pc/selflock") return r.Body is null;
        return (r.Path == "/pc/logout" || Regex.IsMatch(r.Path, @"^/pc/logout\?ago=[0-9]{1,10}$")) && r.Body is null;
    }
}
