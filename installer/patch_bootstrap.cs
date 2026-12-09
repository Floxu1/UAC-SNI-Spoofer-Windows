using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

internal static class PatchBootstrap
{
    internal const string BaselineProduct = "{69B3C541-5445-42EE-AF70-DA949438AFA3}";
    private const string UpgradeCode = "{B10E0497-D1E5-40E7-AF3F-D4DED254424A}";
    private const string BaselineUrl = "https://github.com/Floxu1/UAC-SNI-Spoofer-Windows/releases/download/1.1.3/UAC-Spoofer-Windows-Setup.msi";
    private const string BaselineHash = "27e98ab0fe9bd64a8dcf35ed71bd2a1b749b4fd3c0c214cd2cb855e207eaff05";
    private const long BaselineBytes = 254412756;
    private const string PatchHash = "5907fb446ff8c0f21b6a3a38616cf6c48289686dd3ba4260102ac003195281c0";
    private const long PatchBytes = 52654080;
    private static readonly Version Baseline = new Version(1, 1, 3);
    internal static readonly Version Target = new Version(1, 1, 4);
    private static readonly bool Persian = CultureInfo.CurrentUICulture.TwoLetterISOLanguageName == "fa";
    private static string T(string en, string fa) { return Persian ? fa : en; }

    internal sealed class Installation
    {
        internal readonly string Product;
        internal readonly Version Version;
        internal Installation(string product, Version version) { Product = product; Version = version; }
    }

    [DllImport("msi.dll", CharSet = CharSet.Unicode)]
    private static extern uint MsiEnumRelatedProducts(string upgradeCode, uint reserved, uint index, StringBuilder product);
    [DllImport("msi.dll", CharSet = CharSet.Unicode)]
    private static extern int MsiQueryProductState(string product);
    [DllImport("msi.dll", CharSet = CharSet.Unicode)]
    private static extern uint MsiGetProductInfo(string product, string property, StringBuilder value, ref uint length);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr OpenMutex(uint access, bool inherit, string name);
    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr handle);

    internal static Installation FindInstallation()
    {
        Installation newest = null;
        for (uint index = 0; ; ++index)
        {
            var code = new StringBuilder(39);
            uint result = MsiEnumRelatedProducts(UpgradeCode, 0, index, code);
            if (result == 259) return newest;
            if (result != 0) throw new Win32Exception((int)result);
            string product = code.ToString();
            if (MsiQueryProductState(product) != 5) continue;
            uint length = 64;
            var text = new StringBuilder((int)length);
            result = MsiGetProductInfo(product, "VersionString", text, ref length);
            if (result != 0) throw new Win32Exception((int)result);
            Version parsed = Version.Parse(text.ToString());
            var version = new Version(parsed.Major, parsed.Minor, Math.Max(parsed.Build, 0));
            if (newest == null || version > newest.Version)
                newest = new Installation(product, version);
        }
    }

    private static bool NeedsBaseline(Installation current)
    {
        return current == null || current.Version != Baseline ||
            !String.Equals(current.Product, BaselineProduct, StringComparison.OrdinalIgnoreCase);
    }

    internal static bool ApplyUpdate(Func<Installation> query, Func<int> installBaseline, Func<int> applyPatch)
    {
        Installation current = query();
        if (current != null && current.Version >= Target) return false;
        if (NeedsBaseline(current))
        {
            CheckExit(installBaseline());
            current = query();
            if (current != null && current.Version >= Target) return false;
            if (NeedsBaseline(current))
                throw new InvalidOperationException(T("Windows Installer did not register the official 1.1.3 package.",
                                                      "ویندوز نصب بستهٔ رسمی ۱.۱.۳ را ثبت نکرد."));
        }
        CheckExit(applyPatch());
        current = query();
        if (current == null || current.Version < Target)
            throw new InvalidOperationException(T("Windows Installer did not register version 1.1.4.",
                                                  "ویندوز نسخهٔ ۱.۱.۴ را ثبت نکرد."));
        return true;
    }

    private static void CheckExit(int result)
    {
        if (result == 3010 || result == 1641)
            throw new InvalidOperationException(T("Restart Windows, then open this updater again to finish.",
                                                  "ویندوز را راه‌اندازی مجدد کنید و این به‌روزرسان را دوباره باز کنید."));
        if (result == 1602 || result == 1223) throw new OperationCanceledException();
        if (result != 0)
            throw new InvalidOperationException(T("Windows Installer stopped with error ", "نصب ویندوز با خطا متوقف شد. کد خطا ") + result);
    }

    internal static bool MatchesPackage(Stream stream, long size, string expectedHash)
    {
        if (stream.Length != size) return false;
        stream.Position = 0;
        using (var sha = SHA256.Create())
        {
            string hash = BitConverter.ToString(sha.ComputeHash(stream)).Replace("-", "");
            return String.Equals(hash, expectedHash, StringComparison.OrdinalIgnoreCase);
        }
    }

    private static void PreparePackage(string path, Func<Stream> source, long size, string hash, Action<int> progress)
    {
        if (File.Exists(path))
        {
            using (var existing = File.OpenRead(path))
                if (MatchesPackage(existing, size, hash)) return;
        }
        string partial = path + "." + Guid.NewGuid().ToString("N") + ".part";
        try
        {
            using (var input = source())
            using (var output = new FileStream(partial, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None))
            {
                var buffer = new byte[128 * 1024];
                int previous = -1;
                int count;
                while ((count = input.Read(buffer, 0, buffer.Length)) != 0)
                {
                    if (output.Length + count > size)
                        throw new InvalidDataException(T("Invalid package size.", "حجم فایل نصب معتبر نیست."));
                    output.Write(buffer, 0, count);
                    int percent = (int)(output.Length * 100 / size);
                    if (progress != null && percent != previous) progress(percent);
                    previous = percent;
                }
                if (!MatchesPackage(output, size, hash))
                    throw new InvalidDataException(T("Package verification failed.", "اعتبارسنجی فایل نصب ناموفق بود."));
            }
            if (File.Exists(path)) File.Replace(partial, path, null);
            else File.Move(partial, path);
        }
        finally
        {
            if (File.Exists(partial)) File.Delete(partial);
        }
    }

    private static void RequireClosed()
    {
        IntPtr handle = OpenMutex(0x100000, false, @"Local\UAC-Spoofer-Desktop-v1");
        int error = Marshal.GetLastWin32Error();
        if (handle != IntPtr.Zero) CloseHandle(handle);
        if (handle != IntPtr.Zero || error == 5)
            throw new InvalidOperationException(T("Close UAC Spoofer Desktop, then open this updater again.",
                                                  "برنامهٔ UAC Spoofer Desktop را ببندید و دوباره به‌روزرسان را باز کنید."));
    }

    private static int RunInstaller(string action, string path, long size, string hash)
    {
        RequireClosed();
        using (var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            if (!MatchesPackage(file, size, hash))
                throw new InvalidDataException(T("Package verification failed.", "اعتبارسنجی فایل نصب ناموفق بود."));
            string arguments = action + " \"" + path + "\" /qb /norestart";
            if (action == "/p") arguments += " REINSTALL=ALL REINSTALLMODE=omus";
            var start = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "msiexec.exe"), arguments)
            {
                UseShellExecute = false,
            };
            using (var process = Process.Start(start))
            {
                process.WaitForExit();
                return process.ExitCode;
            }
        }
    }

    internal static void PrepareBaseline(string baseline, Action<int> progress)
    {
        WebResponse response = null;
        try
        {
            PreparePackage(baseline, () =>
            {
                ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12;
                var request = WebRequest.CreateHttp(BaselineUrl);
                request.Timeout = 30000;
                request.ReadWriteTimeout = 30000;
                request.UserAgent = "UAC-Spoofer-Update";
                response = request.GetResponse();
                if (response.ResponseUri.Scheme != Uri.UriSchemeHttps)
                    throw new WebException("HTTPS is required for the installer download.");
                return response.GetResponseStream();
            }, BaselineBytes, BaselineHash, progress);
        }
        finally
        {
            if (response != null) response.Dispose();
        }
    }

    private static bool Update(Form dialog, Action<string, int?> status)
    {
        var current = FindInstallation();
        if (current != null && current.Version >= Target) return false;
        RequireClosed();
        if (NeedsBaseline(current))
        {
            var answer = dialog.Invoke(new Func<DialogResult>(() => MessageBox.Show(dialog,
                T("Setup installs the official 1.1.3 package before applying the update. This may require a 254 MB download. Continue?",
                  "ابتدا بستهٔ رسمی ۱.۱.۳ نصب می‌شود و سپس به‌روزرسانی اعمال می‌شود. ممکن است ۲۵۴ مگابایت دانلود شود. ادامه می‌دهید؟"),
                dialog.Text, MessageBoxButtons.OKCancel, MessageBoxIcon.Information)));
            if ((DialogResult)answer != DialogResult.OK) throw new OperationCanceledException();
        }

        string cache = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "UAC Setup Cache", "1.1.3-to-1.1.4");
        Directory.CreateDirectory(cache);
        string patch = Path.Combine(cache, "UAC-1.1.4.msp");
        string baseline = Path.Combine(cache, "UAC-1.1.3.msi");
        PreparePackage(patch, () => typeof(PatchBootstrap).Assembly.GetManifestResourceStream("UAC.Update.msp"),
                       PatchBytes, PatchHash, null);
        return ApplyUpdate(FindInstallation, () =>
        {
            status(T("Checking the official 1.1.3 installer...", "در حال بررسی بستهٔ رسمی ۱.۱.۳…"), null);
            PrepareBaseline(baseline, percent => status(
                T("Downloading the official 1.1.3 installer... ", "در حال دانلود بستهٔ رسمی ۱.۱.۳… ") + percent + "%", percent));
            status(T("Installing version 1.1.3...", "در حال نصب نسخهٔ ۱.۱.۳…"), null);
            return RunInstaller("/i", baseline, BaselineBytes, BaselineHash);
        }, () =>
        {
            status(T("Installing the 1.1.4 update...", "در حال نصب به‌روزرسانی ۱.۱.۴…"), null);
            return RunInstaller("/p", patch, PatchBytes, PatchHash);
        });
    }

    [STAThread]
    private static void Main()
    {
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        bool first;
        using (var instance = new Mutex(true, @"Local\UAC-Update-1.1.3-to-1.1.4", out first))
        {
            if (!first)
            {
                MessageBox.Show(T("The updater is already running.", "به‌روزرسان در حال اجراست."), "UAC Spoofer Desktop");
                return;
            }
            using (var dialog = new Form())
            {
                dialog.Text = T("UAC Spoofer Desktop Update", "به‌روزرسانی UAC Spoofer Desktop");
                dialog.ClientSize = new Size(420, 100);
                dialog.StartPosition = FormStartPosition.CenterScreen;
                dialog.FormBorderStyle = FormBorderStyle.FixedDialog;
                dialog.ControlBox = false;
                dialog.RightToLeft = Persian ? RightToLeft.Yes : RightToLeft.No;
                dialog.RightToLeftLayout = Persian;
                var label = new Label { Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleCenter,
                    Text = T("Checking the installed version...", "در حال بررسی نسخهٔ نصب‌شده…") };
                var progress = new ProgressBar
                {
                    Dock = DockStyle.Fill,
                    Margin = Padding.Empty,
                    Style = ProgressBarStyle.Marquee,
                    RightToLeftLayout = Persian,
                };
                var layout = new TableLayoutPanel
                {
                    Dock = DockStyle.Fill,
                    Padding = new Padding(22, 12, 22, 16),
                    ColumnCount = 1,
                    RowCount = 2,
                };
                layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
                layout.RowStyles.Add(new RowStyle(SizeType.Absolute, 14));
                layout.Controls.Add(label, 0, 0);
                layout.Controls.Add(progress, 0, 1);
                dialog.Controls.Add(layout);
                dialog.Shown += async (sender, args) =>
                {
                    var ui = SynchronizationContext.Current;
                    string messageText;
                    var icon = MessageBoxIcon.Information;
                    try
                    {
                        messageText = await Task.Run(() => Update(dialog, (message, percent) => ui.Post(_ =>
                        {
                            label.Text = message;
                            progress.Style = percent.HasValue ? ProgressBarStyle.Continuous : ProgressBarStyle.Marquee;
                            if (percent.HasValue) progress.Value = percent.Value;
                        }, null)))
                            ? T("UAC Spoofer Desktop was updated to 1.1.4.", "برنامه به نسخهٔ ۱.۱.۴ به‌روزرسانی شد.")
                            : T("UAC Spoofer Desktop is already up to date.", "برنامه به‌روز است.");
                    }
                    catch (OperationCanceledException)
                    {
                        messageText = T("The installation was cancelled.", "نصب لغو شد.");
                    }
                    catch (WebException)
                    {
                        messageText = T("Could not download the official 1.1.3 installer. Check your connection and try again.",
                                        "دریافت بستهٔ رسمی ۱.۱.۳ ممکن نبود. اتصال اینترنت را بررسی کنید و دوباره امتحان کنید.");
                        icon = MessageBoxIcon.Warning;
                    }
                    catch (Exception error)
                    {
                        messageText = error.Message;
                        icon = MessageBoxIcon.Error;
                    }
                    MessageBox.Show(dialog, messageText, dialog.Text, MessageBoxButtons.OK, icon);
                    dialog.Close();
                };
                Application.Run(dialog);
            }
        }
    }
}
