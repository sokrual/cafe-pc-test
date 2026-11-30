// Throwaway measurement: Windows built-in OCR on the fake ID photos. Prints {file: [lines]} JSON.
using System.Diagnostics;
using System.Text.Json;
using Windows.Graphics.Imaging;
using Windows.Media.Ocr;
using Windows.Storage;

var dir = Path.GetFullPath(args[0]); var scale = double.Parse(args[1]);
Console.Error.WriteLine("languages: " + string.Join(",", OcrEngine.AvailableRecognizerLanguages.Select(l => l.LanguageTag)));
var engine = OcrEngine.TryCreateFromLanguage(new Windows.Globalization.Language("en-US")) ?? OcrEngine.TryCreateFromUserProfileLanguages()
    ?? throw new Exception("no OCR language installed");
var outp = new Dictionary<string, string[]>(); var sw = new Stopwatch();
foreach (var f in Directory.GetFiles(dir, "*.jpg").Order())
{
    var file = await StorageFile.GetFileFromPathAsync(f);
    using var s = await file.OpenAsync(FileAccessMode.Read);
    var dec = await BitmapDecoder.CreateAsync(s);
    sw.Start();
    var bmp = await dec.GetSoftwareBitmapAsync(BitmapPixelFormat.Bgra8, BitmapAlphaMode.Premultiplied, new BitmapTransform
        { ScaledWidth = (uint)(dec.PixelWidth * scale), ScaledHeight = (uint)(dec.PixelHeight * scale), InterpolationMode = BitmapInterpolationMode.Fant },
        ExifOrientationMode.IgnoreExifOrientation, ColorManagementMode.DoNotColorManage);
    var r = await engine.RecognizeAsync(bmp);
    sw.Stop();
    outp[Path.GetFileName(f)] = r.Lines.Select(l => l.Text).ToArray();
}
Console.Error.WriteLine($"avg {sw.Elapsed.TotalSeconds / outp.Count:F3} s/image at scale {scale}");
Console.WriteLine(JsonSerializer.Serialize(outp));
