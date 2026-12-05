using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text.Json;

// Non-release fixture; no application discovery or arbitrary action.
internal static class Program
{
    [DllImport("user32.dll")]
    private static extern nint GetForegroundWindow();

    [STAThread]
    private static int Main(string[] args)
    {
        if (args.Length != 1 || args[0].Length != 32 ||
            args[0].Any(c => !char.IsAsciiHexDigitLower(c)) || args[0].All(c => c == '0') ||
            !Environment.UserInteractive)
            return 1;
        try
        {
            var prefix = @"Global\RDC-410-" + args[0];
            using var ready = EventWaitHandle.OpenExisting(prefix + "-ready");
            using var clicked = EventWaitHandle.OpenExisting(prefix + "-clicked");
            using var stop = EventWaitHandle.OpenExisting(prefix + "-stop");
            using var process = Process.GetCurrentProcess();
            using var form = new Form { Text = "RDC SCM acceptance fixture", Width = 320, Height = 130 };
            var button = new Button { Text = "RDC SCM acceptance button", AccessibleName = "RDC SCM acceptance button", Width = 250, Height = 36, Left = 12, Top = 12 };
            form.Controls.Add(button);
            bool invoked = false;
            button.Click += (_, _) => { invoked = true; clicked.Set(); };
            form.Shown += (_, _) =>
            {
                if (GetForegroundWindow() != form.Handle) { form.Close(); return; }
                var file = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "results", "ready.json"));
                using var stream = new FileStream(file, FileMode.CreateNew, FileAccess.Write, FileShare.Read);
                JsonSerializer.Serialize(stream, new { session = process.SessionId, pid = process.Id,
                    hwnd = unchecked((ulong)form.Handle.ToInt64()), created = process.StartTime.ToFileTimeUtc() });
                stream.Flush(true);
                ready.Set();
            };
            using var timeout = new System.Windows.Forms.Timer { Interval = 90000 };
            timeout.Tick += (_, _) => form.Close();
            var registration = ThreadPool.RegisterWaitForSingleObject(stop, (_, _) =>
            {
                try { form.BeginInvoke(form.Close); } catch (InvalidOperationException) { }
            }, null, 90000, true);
            try { timeout.Start(); Application.Run(form); }
            finally { registration.Unregister(null); }
            return invoked ? 0 : 1;
        }
        catch { return 1; }
    }
}
