using System.Net;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Threading.RateLimiting;
using Cafe;

// Admin PC server, HTTPS only. Gaming PCs call /pc/* with their own token and accept only this server's
// certificate (its fingerprint is in server.pin); staff call /staff/* after a PIN login.
// Usage: Cafe.Server [--data <folder>] [--port 5443] [--seed-test]   (seed = test users + PC1, for automated tests only)
var data = Arg("--data") ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Cafe");
Directory.CreateDirectory(Path.Combine(data, "logs"));
AdminsOnly(data);
// A busy log file costs the line, never the request: before this, a PC login answered 500 while the visit had started
// (measured with the log held open, run 45939488949). The other three programs already skip the line.
void Log(string line) { lock (data) try { File.AppendAllText(Path.Combine(data, "logs", $"server-{DateTime.Now:yyyyMMdd}.log"), $"{DateTime.Now:HH:mm:ss} {line}{Environment.NewLine}"); } catch (IOException) { } }

using var cafe = new CafeCore(Path.Combine(data, "cafe.db"), DbKey(data), log: Log);
var diskProtection = new CounterDiskProtection();
async Task RefreshCounterBitLocker()
{
    var state = "Unknown";
    try
    {
        var start = new ProcessStartInfo
        {
            FileName = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "WindowsPowerShell", "v1.0", "powershell.exe"),
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        start.ArgumentList.Add("-NoProfile");
        start.ArgumentList.Add("-NonInteractive");
        start.ArgumentList.Add("-Command");
        start.ArgumentList.Add("$ErrorActionPreference = 'Stop'; if (-not (Get-Command Get-BitLockerVolume -ErrorAction SilentlyContinue)) { 'Unavailable' } else { $v = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop; if ($v.ProtectionStatus -eq 'On') { 'On' } else { 'Off' } }");
        using var process = Process.Start(start) ?? throw new InvalidOperationException("Could not start PowerShell.");
        var output = process.StandardOutput.ReadToEndAsync();
        var error = process.StandardError.ReadToEndAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        try { await process.WaitForExitAsync(timeout.Token); }
        catch (OperationCanceledException)
        {
            process.Kill(entireProcessTree: true);
            await process.WaitForExitAsync();
            throw;
        }
        var result = (await output).Trim();
        _ = await error;
        state = process.ExitCode == 0 && result is "On" or "Off" or "Unavailable" ? result : "Unknown";
    }
    catch
    {
        state = "Unknown";
    }
    diskProtection.SetState(state);
    Log($"Counter PC BitLocker status: {state}");
}
if (args.Contains("--seed-test")) Seed(cafe, data, args.Contains("--seed-offline-lock"), args.Contains("--seed-offline-secret-test"));
// INSTALL-ADMIN, as admin on the counter PC, before the first start: one key file per gaming PC (PC1.token ...), then exit.
// No network door for this: it runs only on this PC, and only while there is no account yet.
// On an update (--renew-unused-keys): new keys for the PCs not installed yet; the old copies stop working.
var pcCount = Arg("--add-pcs");
if (pcCount is not null || args.Contains("--renew-unused-keys"))
{
    var outDir = Arg("--out") ?? throw new ArgumentException("--add-pcs and --renew-unused-keys need --out <folder>");
    foreach (var (name, token) in pcCount is null ? cafe.RenewUnusedPcKeys() : cafe.AddPcsAtInstall(int.Parse(pcCount)))
    {
        File.WriteAllText(Path.Combine(outDir, $"{name}.token"), token);
        Log($"key made at install for {name}");
        Console.WriteLine(name);
    }
    return;
}
var cert = Cert(data);

var builder = WebApplication.CreateBuilder();
builder.Host.UseWindowsService(o => o.ServiceName = "CafeServer"); // a Windows service at the cafe; a normal program in tests
builder.WebHost.ConfigureKestrel(k =>
{
    k.Listen(IPAddress.Any, int.Parse(Arg("--port") ?? "5443"), l => l.UseHttps(cert));
    k.Limits.MaxRequestBodySize = 16 * 1024; // every request here is tiny
});
// PIN guessing: besides the per-account lockout, each network address gets 10 login tries a minute
builder.Services.AddRateLimiter(o =>
{
    o.RejectionStatusCode = 429;
    o.AddPolicy("login", c => RateLimitPartition.GetFixedWindowLimiter(c.Connection.RemoteIpAddress?.ToString() ?? "?", _ => new() { PermitLimit = 10, Window = TimeSpan.FromMinutes(1) }));
});
builder.Logging.ClearProviders(); // our own log file below; never the request bodies (they carry PINs)
var app = builder.Build();
app.UseRateLimiter();
var staffTokens = new StaffTokens();

app.Use(async (ctx, next) =>
{
    if (ctx.Request.Path.StartsWithSegments("/staff")
        && !StaffLoginNetwork.Allows(ctx.Connection.RemoteIpAddress, ctx.Connection.LocalIpAddress))
    {
        ctx.Response.StatusCode = 403;
        ctx.Response.ContentType = "text/plain; charset=utf-8";
        await ctx.Response.WriteAsync(StaffLoginNetwork.RefusalMessage);
        return;
    }
    await next(ctx);
});
app.Use(async (ctx, next) => // second wall behind the firewall rule: nothing from outside the shop network gets an answer
{
    if (ShopNetwork.Allows(ctx.Connection.RemoteIpAddress)) { await next(ctx); return; }
    ctx.Response.StatusCode = 403; Log($"refused {ctx.Connection.RemoteIpAddress}: not on the shop network");
});
app.Use(async (ctx, next) => // rule breaks become a 400 with a plain message, bad tokens a 401; never a stack trace
{
    try { await next(ctx); }
    catch (CafeException e) { ctx.Response.StatusCode = 400; await ctx.Response.WriteAsJsonAsync(new { error = e.Message }); }
    catch (UnauthorizedAccessException) { ctx.Response.StatusCode = 401; Log($"refused {ctx.Request.Path} from {ctx.Connection.RemoteIpAddress}"); }
    catch (Exception e) { ctx.Response.StatusCode = 500; Log($"ERROR {ctx.Request.Path}: {e}"); }
});

string TokenOf(HttpContext c) => c.Request.Headers.Authorization.ToString().Replace("Bearer ", "");
long Owner(HttpContext c) { var u = Staff(c); return cafe.IsOwner(u) ? u : throw new CafeException("Only the owner can do this."); }
string Pc(HttpContext c) => cafe.PcByToken(c.Request.Headers["X-Pc-Token"].ToString(), c.Request.Headers["X-Pc-Bind"].ToString()) ?? throw new UnauthorizedAccessException();
long Staff(HttpContext c)
{
    return staffTokens.Check(TokenOf(c)) ?? throw new UnauthorizedAccessException();
}

app.MapGet("/pc/state", (HttpContext c) => { var pc = Pc(c); var st = cafe.StateOf(pc); cafe.PcSeen(pc); return st; });
// game saves: a PC stores them for a visit that just ended on it and gets them back for the visit on it now
var saves = new GameSaves(Path.Combine(data, "saves"), DbKey(data), cafe);
app.MapPut("/pc/saves/{session:long}", async (HttpContext c, long session) =>
{
    var pc = Pc(c);
    c.Features.Get<Microsoft.AspNetCore.Http.Features.IHttpMaxRequestBodySizeFeature>()!.MaxRequestBodySize = (cafe.SaveLimitMb + 1) * 1024L * 1024;
    using var body = new MemoryStream();
    await c.Request.Body.CopyToAsync(body);
    GameSaves.Result result;
    try { result = saves.Put(pc, session, body.ToArray()); }
    catch (InvalidDataException) { throw new CafeException("The saves are not a valid zip file."); }
    Log($"{pc} game saves of visit {session}: {result}");
    return Results.StatusCode(result switch { GameSaves.Result.Kept => 200, GameSaves.Result.OverLimit => 413, GameSaves.Result.OlderThanKept => 409, _ => 204 });
});
app.MapGet("/pc/saves", (HttpContext c) => saves.Get(Pc(c)) is { } zip ? Results.Bytes(zip, "application/zip") : Results.NoContent());
// gaming PCs update themselves (FindUpdate in the watchdog): the signed file list INSTALL-ADMIN put in data\updates,
// and those files. The counter only hands them out; each PC checks the signature and every file's SHA-256 itself.
var updates = Path.Combine(data, "updates");
app.MapGet("/pc/update", (HttpContext c) =>
{
    Pc(c);
    var list = Path.Combine(updates, "update.json");
    return File.Exists(list)
        ? Results.Ok(new { manifest = Convert.ToBase64String(File.ReadAllBytes(list)), signature = File.ReadAllText(Path.Combine(updates, "update.sig")).Trim() })
        : Results.NotFound();
});
app.MapGet("/pc/update/file/{*path}", (HttpContext c, string path) =>
{
    Pc(c);
    var root = Path.GetFullPath(Path.Combine(updates, "files")) + Path.DirectorySeparatorChar;
    var full = Path.GetFullPath(Path.Combine(root, path));
    return full.StartsWith(root, StringComparison.OrdinalIgnoreCase) && File.Exists(full)
        ? Results.Stream(File.OpenRead(full), "application/octet-stream")
        : Results.NotFound();
});
var slowOfflineData = args.Contains("--seed-test") ? Arg("--test-slow-offline-data") : null; // tests only (a seeded test database): while this file exists, answers with no staff arrive 9 s late
app.MapGet("/pc/offline-unlock-data", async (HttpContext c) =>
{
    Pc(c); // a PC token, never a staff/customer login, is required to retrieve authenticator secrets
    var data = new { rate = cafe.Rate, accounts = cafe.OfflineUnlockAccounts(), serverTimeUtc = DateTime.UtcNow, maxOfflineUnlockMinutes = cafe.MaxOfflineUnlockMinutes };
    if (slowOfflineData is not null && File.Exists(slowOfflineData) && data.accounts.Count == 0) { File.AppendAllText(slowOfflineData, "slow\n"); await Task.Delay(9000); }
    return data;
});
app.MapPost("/pc/offline-sales", (HttpContext c, OfflineSaleBody b) =>
{
    var pc = Pc(c);
    try { return Results.Ok(new { session = cafe.ProcessOfflineSale(pc, new OfflineSaleRequest(b.SaleId, b.Phone, b.Code, b.Step, b.Minutes, b.Method, b.UpiLast4, b.Session)) }); }
    catch (CafeException e)
    {
        cafe.ReviewOfflineSale(pc, b.SaleId, b.Phone, e.Message, b.Minutes, b.Step);
        throw;
    }
});
app.MapPost("/pc/login", (HttpContext c, LoginBody b) => { var pc = Pc(c); var st = cafe.PcLogin(pc, b.Phone, b.Pin); Log($"{pc} login session {st.Session}"); return st; }).RequireRateLimiting("login");
app.MapPost("/pc/selflock", (HttpContext c) => cafe.PcSelfLock(Pc(c)));
app.MapPost("/pc/setup-mode", (HttpContext c, bool on) => { cafe.PcSetupMode(Pc(c), on); return Results.Ok(); });
app.MapPost("/pc/wifi-alert", (HttpContext c, WifiAlertBody b) => { cafe.PcWifiAlert(Pc(c), b.Network, b.Router); return Results.Ok(); });
app.MapPost("/pc/tamper", (HttpContext c, TamperBody b) => { var pc = Pc(c); cafe.PcTamper(pc, b.What, b.Locked); Log($"{pc} lock screen report: {b.What}, locked {b.Locked}"); return Results.Ok(); });
app.MapPost("/pc/pen-drive", (HttpContext c, PenDriveBody b) => cafe.PcPenDrive(Pc(c), b.Device, b.Name));
app.MapPost("/pc/pen-drive/{id:long}/scan", (HttpContext c, long id, PenDriveScanBody b) => { cafe.PcPenDriveScan(Pc(c), id, b.Threats); return Results.Ok(); });
app.MapGet("/staff/pen-drives", (HttpContext c) => cafe.PenDriveRequests(Staff(c)));
app.MapPost("/staff/pen-drives/{id:long}", (HttpContext c, long id, PenDriveAccessBody b) => { cafe.AnswerPenDrive(Staff(c), id, b.Access); return Results.Ok(); });
app.MapPost("/pc/logout", (HttpContext c, long? ago) => { var pc = Pc(c); var bill = cafe.PcLogout(pc, ago ?? 0); Log($"{pc} logout session {bill.SessionId} used {bill.Used} (sent {ago ?? 0}s late)"); return bill; });

app.MapPost("/staff/login", (HttpContext c, LoginBody b) =>
{
    var user = cafe.StaffLogin(b.Phone, b.Pin, b.Code);
    return Results.Ok(new { token = staffTokens.Issue(user) }); // shortcut: in memory, so a server restart logs staff out
}).RequireRateLimiting("login");
// first start: the owner's account, typed on the counter PC itself (never from another PC on the network)
app.MapGet("/setup", () => new { needsOwner = cafe.NeedsOwner() });
app.MapPost("/setup/owner", (HttpContext c, UserBody b) =>
{
    if (c.Connection.RemoteIpAddress is not IPAddress from || !IPAddress.IsLoopback(from))
        return Results.Json(new { error = "Make the owner account on the counter PC itself." }, statusCode: 403);
    var id = cafe.AddUser(null, Role.Owner, b.Name, b.Phone, b.Pin);
    Log($"owner account made from the counter PC (user {id})");
    return Results.Ok(new { id });
}).RequireRateLimiting("login");
app.MapPost("/staff/logout", (HttpContext c) => { staffTokens.End(TokenOf(c)); return Results.Ok(); });
// customers go through the register (B4); owner and staff accounts do not
app.MapPost("/staff/users", (HttpContext c, UserBody b) => new { id = b.Role == Role.Customer
    ? cafe.AddCustomer(Staff(c), b.Name, b.Phone, b.Pin, b.Details ?? new())
    : cafe.AddUser(Staff(c), b.Role, b.Name, b.Phone, b.Pin) });
app.MapGet("/staff/register-form", (HttpContext c) =>
{
    Staff(c);
    var r = cafe.Register;
    return new { r.Address, r.BirthDate, r.Gender, r.IdShown, idTypes = CafeCore.IdTypes, genders = CafeCore.Genders };
});
app.MapPost("/staff/users/pin", (HttpContext c, LoginBody b) => { cafe.ResetPin(Staff(c), b.Phone, b.Pin); return Results.Ok(); });
app.MapGet("/staff/pcs", (HttpContext c) => cafe.Pcs(Staff(c)));
app.MapGet("/staff/settings/time-lock", (HttpContext c) => { Owner(c); return new { lockWhenTimeRunsOut = cafe.LockWhenTimeRunsOut }; });
app.MapPost("/staff/settings/time-lock", (HttpContext c, TimeLockBody b) => { cafe.SetLockWhenTimeRunsOut(Owner(c), b.Enabled); return new { lockWhenTimeRunsOut = cafe.LockWhenTimeRunsOut }; });
app.MapGet("/staff/settings/offline-unlock", (HttpContext c) => { Owner(c); return new { maxOfflineUnlockMinutes = cafe.MaxOfflineUnlockMinutes }; });
app.MapGet("/staff/settings/saves", (HttpContext c) => { Owner(c); return new { limitMb = cafe.SaveLimitMb, keepDays = cafe.SaveKeepDays }; });
app.MapPost("/staff/settings/saves", (HttpContext c, SaveRulesBody b) =>
{
    cafe.SetSaveRules(Owner(c), b.LimitMb, b.KeepDays);
    return new { limitMb = cafe.SaveLimitMb, keepDays = cafe.SaveKeepDays };
});
object RegisterView(RegisterRules rules) => new
{
    notice = CafeCore.RegisterNotice,
    regions = CafeCore.RegisterRegions.Select(r => new { code = r.Code, name = r.Name, available = r.Available }),
    rules,
    belowMinimum = CafeCore.BelowMinimum(rules),
};
app.MapGet("/staff/settings/register", (HttpContext c) => { Owner(c); return RegisterView(cafe.Register); });
app.MapPost("/staff/settings/register/region", (HttpContext c, RegionBody b) => RegisterView(cafe.SetRegisterRegion(Owner(c), b.Region)));
app.MapPost("/staff/settings/register", (HttpContext c, RegisterBody b) => RegisterView(cafe.SetRegister(Owner(c), b.Rules, b.AcceptRisk)));
app.MapPost("/staff/settings/offline-unlock", (HttpContext c, OfflineUnlockLimitBody b) =>
{
    cafe.SetMaxOfflineUnlockMinutes(Owner(c), b.Minutes);
    return new { maxOfflineUnlockMinutes = cafe.MaxOfflineUnlockMinutes };
});
app.MapGet("/staff/offline-unlock-people", (HttpContext c) => cafe.OfflineUnlockPeople(Owner(c)));
app.MapPost("/staff/offline-unlock-person", (HttpContext c, OfflineUnlockPersonBody b) =>
{
    cafe.SetOfflineUnlockEnabled(Owner(c), b.Phone, b.Enabled);
    return Results.Ok();
});
app.MapPost("/staff/logins/end-others", (HttpContext c) =>
{
    var owner = Owner(c);
    var ended = staffTokens.EndAllExcept(TokenOf(c));
    cafe.AuditEndOtherCounterLogins(owner, ended);
    return new { ended };
});
app.MapPost("/staff/logins/end-person", (HttpContext c, EndPersonLoginsBody b) =>
{
    var owner = Owner(c);
    var user = cafe.CounterLoginUser(owner, b.Phone);
    var ended = staffTokens.EndFor(user);
    cafe.AuditEndPersonCounterLogins(owner, b.Phone, ended);
    return new { ended };
});
app.MapGet("/staff/alerts", (HttpContext c) => cafe.OfflineUnlockAlerts(Owner(c)));
app.MapGet("/staff/security/bitlocker", (HttpContext c) =>
{
    var user = Staff(c);
    return Results.Ok(new { warning = diskProtection.WarningFor(cafe.IsOwner(user)) });
});
// the reply is what the new gaming PC needs: its key (shown once) and the server's certificate fingerprint
app.MapPost("/staff/pcs", (HttpContext c, PcBody b) => new { token = cafe.AddPc(Staff(c), b.Pc), pin = File.ReadAllText(Path.Combine(data, "server.pin")) });
app.MapDelete("/staff/pcs/{pc}", (HttpContext c, string pc) => { cafe.RemovePc(Staff(c), pc); return Results.Ok(); });
app.MapPost("/staff/two-step/start", (HttpContext c) =>
{
    Owner(c);
    var secret = CafeCore.NewTwoStepSecret();
    return new { secret, uri = $"otpauth://totp/Gaming%20Cafe?secret={secret}&issuer=Gaming%20Cafe" };
});
app.MapPost("/staff/two-step/on", (HttpContext c, TwoStepBody b) => new { recovery = cafe.TurnOnTwoStep(Owner(c), b.Secret, b.Code) });
app.MapPost("/staff/two-step/staff/start", (HttpContext c, PhoneBody b) =>
{
    var secret = cafe.StartTwoStepFor(Owner(c), b.Phone);
    return new { secret, uri = $"otpauth://totp/Gaming%20Cafe?secret={secret}&issuer=Gaming%20Cafe" };
});
app.MapPost("/staff/two-step/staff/on", (HttpContext c, StaffTwoStepBody b) =>
    new { recovery = cafe.TurnOnTwoStepFor(Owner(c), b.Phone, b.Secret, b.Code) });
app.MapPost("/staff/two-step/offline/start", (HttpContext c, PhoneBody b) =>
{
    var secret = cafe.StartOfflineUnlockFor(Owner(c), b.Phone);
    return new { secret, uri = $"otpauth://totp/Gaming%20Cafe%20Offline?secret={secret}&issuer=Gaming%20Cafe%20Offline" };
});
app.MapPost("/staff/two-step/offline/on", (HttpContext c, StaffTwoStepBody b) =>
{
    cafe.TurnOnOfflineUnlockFor(Owner(c), b.Phone, b.Secret, b.Code);
    return Results.Ok();
});
app.MapPost("/staff/lock", (HttpContext c, PcBody b) => { cafe.Lock(Staff(c), b.Pc, b.Message); return cafe.StateOf(b.Pc); });
app.MapPost("/staff/unlock", (HttpContext c, PcBody b) => { cafe.Unlock(Staff(c), b.Pc); return cafe.StateOf(b.Pc); });
app.MapGet("/staff/state/{pc}", (HttpContext c, string pc) => { Staff(c); return cafe.StateOf(pc); });
app.MapGet("/staff/bill/{session:long}", (HttpContext c, long session) => { Staff(c); return cafe.BillFor(session); });
app.MapGet("/staff/review", (HttpContext c) => { Staff(c); return cafe.ForReview(); });

// Counter screen (B5.2): one page plus its script, built into the server. Like every /staff address it opens
// only on the counter PC or over Tailscale; the page itself holds no data until a staff login.
var page = new Dictionary<string, (string Type, string Text)>
{
    ["/staff/"] = ("text/html; charset=utf-8", Resource("counter.html")), // routing also matches "/staff"
    ["/staff/counter.js"] = ("text/javascript; charset=utf-8", Resource("counter.js")),
};
foreach (var (path, (type, text)) in page)
    app.MapGet(path, (HttpContext c) =>
    {
        c.Response.Headers.ContentSecurityPolicy = "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";
        c.Response.Headers.XContentTypeOptions = "nosniff";
        c.Response.Headers["Referrer-Policy"] = "no-referrer";
        c.Response.Headers.CacheControl = "no-store";
        return Results.Text(text, type);
    });
app.MapGet("/staff/counter", (HttpContext c) => cafe.Counter(Staff(c)));
app.MapGet("/staff/customers/{phone}", (HttpContext c, string phone) => cafe.FindCustomer(Staff(c), phone));
app.MapPost("/staff/sessions", (HttpContext c, StartBody b) =>
{
    var by = Staff(c);
    var user = cafe.FindCustomer(by, b.Phone).Id;
    return new
    {
        session = b.Mode switch
        {
            "prepaid" => cafe.StartPrepaid(by, b.Pc, user, b.Minutes ?? 0),
            "postpaid" => cafe.StartPostpaid(by, b.Pc, user),
            "plan" => cafe.StartOnPlan(by, b.Pc, user),
            _ => throw new CafeException("Choose pay now, pay at the end, or plan time."),
        }
    };
});
app.MapPost("/staff/sessions/{id:long}/stop", (HttpContext c, long id) => cafe.Stop(Staff(c), id));
app.MapPost("/staff/sessions/{id:long}/time", (HttpContext c, long id, MinutesBody b) => { cafe.AddTime(Staff(c), id, b.Minutes); return Results.Ok(); });
app.MapPost("/staff/sessions/{id:long}/pay", (HttpContext c, long id, PayBody b) => { cafe.Pay(Staff(c), id, b.Method, b.Amount, b.UpiLast4); return cafe.BillFor(id); });
app.MapGet("/staff/rate-cards", (HttpContext c) => cafe.RateCards(Staff(c)));
app.MapPost("/staff/rate-cards", (HttpContext c, RateCardBody b) => { cafe.SaveRateCard(Staff(c), b.Name, b.Rate); return Results.Ok(); });
app.MapPost("/staff/rate-cards/use", (HttpContext c, NameBody b) => { cafe.UseRateCard(Staff(c), b.Name); return Results.Ok(); });
app.MapDelete("/staff/rate-cards/{name}", (HttpContext c, string name) => { cafe.DeleteRateCard(Staff(c), name); return Results.Ok(); });
app.MapGet("/staff/membership-plans", (HttpContext c) => cafe.MembershipPlans(Staff(c)));
app.MapPost("/staff/membership-plans", (HttpContext c, MembershipPlan b) => { cafe.SaveMembershipPlan(Staff(c), b); return Results.Ok(); });
app.MapDelete("/staff/membership-plans/{name}", (HttpContext c, string name) => { cafe.DeleteMembershipPlan(Staff(c), name); return Results.Ok(); });
app.MapPost("/staff/memberships", (HttpContext c, MembershipSaleBody b) =>
{
    var by = Staff(c);
    return new { ends = cafe.SellMembership(by, cafe.FindCustomer(by, b.Phone).Id, b.Plan, b.Method, b.UpiLast4, b.Offer) };
});
app.MapGet("/staff/offers", (HttpContext c) => { Staff(c); return new { offers = cafe.Offers(), happyHours = cafe.HappyHours() }; });
app.MapPost("/staff/offers", (HttpContext c, Offer b) => { cafe.SaveOffer(Staff(c), b); return Results.Ok(); });
app.MapDelete("/staff/offers/{name}", (HttpContext c, string name) => { cafe.DeleteOffer(Staff(c), name); return Results.Ok(); });
app.MapPost("/staff/happy-hours", (HttpContext c, HappyHour b) => new { id = cafe.AddHappyHour(Staff(c), b) });
app.MapDelete("/staff/happy-hours/{id:long}", (HttpContext c, long id) => { cafe.DeleteHappyHour(Staff(c), id); return Results.Ok(); });
app.MapPost("/staff/sessions/{id:long}/offer", (HttpContext c, long id, NameBody b) => { cafe.ApplyOffer(Staff(c), id, b.Name); return cafe.BillFor(id); });
// Items (B5.11): the owner keeps the lists and prices, staff add items to a visit or sell at the counter.
app.MapGet("/staff/items", (HttpContext c) => cafe.Items(Staff(c)));
app.MapPost("/staff/item-categories", (HttpContext c, NameBody b) => { cafe.SaveCategory(Staff(c), b.Name); return Results.Ok(); });
app.MapDelete("/staff/item-categories/{name}", (HttpContext c, string name) => { cafe.DeleteCategory(Staff(c), name); return Results.Ok(); });
app.MapPost("/staff/items", (HttpContext c, ItemBody b) => { cafe.SaveItem(Staff(c), b.Category, b.Name, b.Price); return Results.Ok(); });
app.MapDelete("/staff/items/{id:long}", (HttpContext c, long id) => { cafe.DeleteItem(Staff(c), id); return Results.Ok(); });
app.MapPost("/staff/sessions/{id:long}/items", (HttpContext c, long id, SaleBody b) => { cafe.SellItem(Staff(c), id, b.Item, b.Qty, b.Note); return cafe.BillFor(id); });
app.MapPost("/staff/counter-sales", (HttpContext c, SaleBody b) => new { amount = cafe.CounterSale(Staff(c), b.Item, b.Qty, b.Note, b.Method ?? "", b.UpiLast4, b.Offer) });
app.MapGet("/staff/reports/items", (HttpContext c, DateOnly from, DateOnly to) => cafe.ItemReport(Staff(c), from, to));
app.MapPost("/staff/shift/open", (HttpContext c) => new { shift = cafe.OpenShift(Staff(c)) });
app.MapPost("/staff/shift/close", (HttpContext c, CashBody b) => { var (expected, difference) = cafe.CloseShift(Staff(c), b.Counted); return new { expected, difference }; });

Log($"started v{System.Reflection.Assembly.GetEntryAssembly()?.GetName().Version}, certificate {cert.Thumbprint}");
app.Lifetime.ApplicationStarted.Register(() => _ = Task.Run(async () =>
{
    using var timer = new PeriodicTimer(TimeSpan.FromSeconds(1));
    try
    {
        while (await timer.WaitForNextTickAsync(app.Lifetime.ApplicationStopping))
        {
            try { cafe.EnforceTimeLimits(); }
            catch (Exception e) { Log($"time expiry check failed: {e.Message}"); }
        }
    }
    catch (OperationCanceledException) { }
}));
app.Lifetime.ApplicationStarted.Register(() => _ = Task.Run(async () =>
{
    try
    {
        await RefreshCounterBitLocker();
        using var timer = new PeriodicTimer(TimeSpan.FromHours(3));
        while (true)
        {
            try { if (saves.Cleanup(DateTime.UtcNow) is > 0 and var n) Log($"game saves of {n} customers deleted: no visit in {cafe.SaveKeepDays} days"); }
            catch (Exception e) { Log($"game saves clean-up failed: {e.Message}"); }
            if (!await timer.WaitForNextTickAsync(app.Lifetime.ApplicationStopping)) break;
            await RefreshCounterBitLocker();
        }
    }
    catch (OperationCanceledException) { }
}));
// S5: a gaming PC that lost the counter PC (the router gave it a new address) asks the shop network where the cafe
// server is. The answer only says "here", never more than was asked; the PC then checks the certificate (server.pin).
_ = Task.Run(async () =>
{
    try
    {
        using var udp = new System.Net.Sockets.UdpClient(new IPEndPoint(IPAddress.Any, 5442));
        while (true)
        {
            try
            {
                var asked = await udp.ReceiveAsync();
                if (ShopNetwork.Allows(asked.RemoteEndPoint.Address) && asked.Buffer.AsSpan().SequenceEqual("GAMINGCAFE-WHERE"u8))
                    await udp.SendAsync("GAMINGCAFE-HERE"u8.ToArray(), asked.RemoteEndPoint);
            }
            catch (System.Net.Sockets.SocketException e) when (e.SocketErrorCode == System.Net.Sockets.SocketError.ConnectionReset) { }   // Windows reports an earlier reply that found nobody listening
        }
    }
    catch (Exception e) { Log($"counter search answers are off: {e.Message}"); }   // e.g. a second server on this PC (tests)
});
app.Run();

static string Resource(string name)
{
    using var s = typeof(Program).Assembly.GetManifestResourceStream(name) ?? throw new InvalidOperationException($"missing {name}");
    return new StreamReader(s).ReadToEnd();
}

string? Arg(string name) => Array.IndexOf(args, name) is var i and >= 0 && i + 1 < args.Length ? args[i + 1] : null;

// DPAPI machine scope lets any Windows account on this PC decrypt db.key, so only Administrators and SYSTEM may
// open this folder (the server runs as a SYSTEM service at the cafe; staff Windows accounts can't read it).
static void AdminsOnly(string dir)
{
    var acl = new System.Security.AccessControl.DirectorySecurity();
    acl.SetAccessRuleProtection(true, false);
    foreach (var sid in new[] { "S-1-5-32-544", "S-1-5-18" })
        acl.AddAccessRule(new(new System.Security.Principal.SecurityIdentifier(sid), System.Security.AccessControl.FileSystemRights.FullControl,
            System.Security.AccessControl.InheritanceFlags.ContainerInherit | System.Security.AccessControl.InheritanceFlags.ObjectInherit,
            System.Security.AccessControl.PropagationFlags.None, System.Security.AccessControl.AccessControlType.Allow));
    new DirectoryInfo(dir).SetAccessControl(acl);
}

// The database key is random, made once, and stored encrypted with Windows DPAPI for this machine only.
static string DbKey(string data)
{
    var file = Path.Combine(data, "db.key");
    if (!File.Exists(file)) File.WriteAllBytes(file, ProtectedData.Protect(RandomNumberGenerator.GetBytes(32), null, DataProtectionScope.LocalMachine));
    return Convert.ToHexString(ProtectedData.Unprotect(File.ReadAllBytes(file), null, DataProtectionScope.LocalMachine));
}

// Our own certificate, made once (10 years), stored DPAPI-encrypted. PCs pin its SHA-256, so no outside CA is involved.
static X509Certificate2 Cert(string data)
{
    var file = Path.Combine(data, "server.pfx.dpapi");
    if (!File.Exists(file))
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var req = new CertificateRequest("CN=cafe-admin", key, HashAlgorithmName.SHA256);
        using var made = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(10));
        File.WriteAllBytes(file, ProtectedData.Protect(made.Export(X509ContentType.Pfx), null, DataProtectionScope.LocalMachine));
    }
    var cert = X509CertificateLoader.LoadPkcs12(ProtectedData.Unprotect(File.ReadAllBytes(file), null, DataProtectionScope.LocalMachine), null);
    File.WriteAllText(Path.Combine(data, "server.pin"), Convert.ToHexString(SHA256.HashData(cert.RawData))); // goes into each PC's settings
    return cert;
}

static void Seed(CafeCore cafe, string data, bool offlineLockTest, bool offlineSecretTest)
{
    if (File.Exists(Path.Combine(data, "pc1.token"))) return; // already seeded
    // test users with known PINs only ever go into an empty test database, never into a cafe's (CWE-489). The first-owner
    // rule already stops them there, but with a crash; this says why and stops cleanly.
    if (cafe.HasUsers()) { Console.Error.WriteLine("refused --seed-test: this database already has accounts"); Environment.Exit(2); }
    var owner = cafe.AddUser(null, Role.Owner, "Owner", "9000000001", "432100");
    var staff = cafe.AddUser(owner, Role.Staff, "Staff", "9000000002", "111111");
    var customer = cafe.AddUser(staff, Role.Customer, "Test Customer", "9000000003", "2222");
    if (offlineLockTest) cafe.BuyPlan(staff, customer, 1, 7, 0, "cash");
    if (offlineSecretTest)
    {
        var ownerCounter = CafeCore.NewTwoStepSecret();
        var ownerOffline = CafeCore.NewTwoStepSecret();
        var staffCounter = CafeCore.NewTwoStepSecret();
        var staffOffline = CafeCore.NewTwoStepSecret();
        var step = DateTimeOffset.UtcNow.ToUnixTimeSeconds() / 30;
        cafe.TurnOnTwoStepFor(owner, "9000000001", ownerCounter, CafeCore.Totp(CafeCore.FromBase32(ownerCounter), step));
        cafe.TurnOnOfflineUnlockFor(owner, "9000000001", ownerOffline, CafeCore.Totp(CafeCore.FromBase32(ownerOffline), step));
        cafe.TurnOnTwoStepFor(owner, "9000000002", staffCounter, CafeCore.Totp(CafeCore.FromBase32(staffCounter), step));
        cafe.TurnOnOfflineUnlockFor(owner, "9000000002", staffOffline, CafeCore.Totp(CafeCore.FromBase32(staffOffline), step));
        File.WriteAllText(Path.Combine(data, "offline-secret-fixture.json"),
            JsonSerializer.Serialize(new { ownerCounter, ownerOffline, staffCounter, staffOffline }));
    }
    File.WriteAllText(Path.Combine(data, "pc1.token"), cafe.AddPc(owner, "PC1"));
}

record LoginBody(string Phone, string Pin, string? Code = null);
record UserBody(Role Role, string Name, string Phone, string Pin, CustomerDetails? Details = null);
record TwoStepBody(string Secret, string Code);
record PhoneBody(string Phone);
record StaffTwoStepBody(string Phone, string Secret, string Code);
record OfflineSaleBody(string SaleId, string Phone, string Code, long Step, int Minutes, string Method, string? UpiLast4, long? Session);
record PcBody(string Pc, string? Message);
record TimeLockBody(bool Enabled);
record PenDriveBody(string Device, string Name);
record WifiAlertBody(string Network, string Router);
record TamperBody(string What, bool Locked);
record PenDriveScanBody(bool Threats);
record PenDriveAccessBody(string Access);
record OfflineUnlockLimitBody(int Minutes);
record OfflineUnlockPersonBody(string Phone, bool Enabled);
record EndPersonLoginsBody(string Phone);
record StartBody(string Pc, string Phone, string Mode, int? Minutes);
record MinutesBody(int Minutes);
record RegionBody(string Region);
record RegisterBody(RegisterRules Rules, bool AcceptRisk);
record SaveRulesBody(int LimitMb, int KeepDays);
record PayBody(string Method, long Amount, string? UpiLast4);
record CashBody(long Counted);
record RateCardBody(string Name, Rate Rate);
record NameBody(string Name);
record ItemBody(string Category, string Name, long Price);
record SaleBody(long Item, int Qty, string? Note, string? Method = null, string? UpiLast4 = null, string? Offer = null);
record MembershipSaleBody(string Phone, string Plan, string Method, string? UpiLast4, string? Offer = null);
