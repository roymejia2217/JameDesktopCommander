using FlaUI.UIA3;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using System.Windows.Forms;

namespace DesktopCommander.UiBridge.Tests;

// No existing user window is used. These controls belong solely to the test
// process. The form is not activated and no input is injected into the desktop.
[TestClass]
public sealed class NativeSemanticActionTests
{
    private sealed class TestForm : Form
    {
        protected override bool ShowWithoutActivation => true;
        protected override CreateParams CreateParams
        {
            get
            {
                var result = base.CreateParams;
                result.ExStyle |= 0x08000000; // WS_EX_NOACTIVATE
                return result;
            }
        }
    }

    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    [TestCategory("InteractiveDesktop")]
    [Timeout(90000, CooperativeCancellation = true)]
    public async Task RealProviderInvokesAndSetsValueWithoutCoordinateInput(bool officialTunnel)
    {
        using var cancellation = new CancellationTokenSource(TimeSpan.FromSeconds(70));
        var cancellationToken = cancellation.Token;
        Assert.IsTrue(Environment.UserInteractive, "An interactive test session is required.");
        var ready = new TaskCompletionSource<(Form Window, nint Root, nint Foreign)>(
            TaskCreationOptions.RunContinuationsAsynchronously);
        var clicked = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var changed = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        var checkedValue = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var selectedValue = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        var thread = new Thread(() =>
        {
            try
            {
                using Form form = officialTunnel ? new Form() : new TestForm();
                form.Text = "RDC semantic action test fixture";
                form.Width = 380;
                form.Height = 275;
                var button = new Button { Text = "Fixture action", Left = 8, Top = 8, Width = 140 };
                var edit = new TextBox { AccessibleName = "Fixture text", Left = 8, Top = 42, Width = 180 };
                var password = new TextBox { AccessibleName = "Fixture protected", Left = 8, Top = 76, Width = 180, UseSystemPasswordChar = true };
                using var other = new TestForm { Text = "Independent RDC fixture", Width = 240, Height = 100 };
                var foreign = new Button { Text = "Foreign fixture button" };
                other.Controls.Add(foreign);
                var check = new CheckBox { Text = "Fixture toggle", Left = 8, Top = 110, Width = 140 };
                var list = new ListBox { AccessibleName = "Fixture choices", Left = 8, Top = 145, Width = 180, Height = 60 };
                list.Items.AddRange(["Fixture option A", "Fixture option B"]);
                form.Controls.AddRange([button, edit, password, check, list]);
                check.CheckedChanged += (_, _) => checkedValue.TrySetResult(check.Checked);
                list.SelectedIndexChanged += (_, _) => selectedValue.TrySetResult((string)list.SelectedItem!);
                button.Click += (_, _) => clicked.TrySetResult();
                edit.TextChanged += (_, _) => changed.TrySetResult(edit.Text);
                form.Shown += (_, _) => {
                    other.Show();
                    ready.TrySetResult((form, form.Handle, foreign.Handle));
                };
                Application.Run(form);
            }
            catch (Exception error)
            {
                ready.TrySetException(error);
            }
        }) { IsBackground = true };
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        Form? window = null;
        try
        {
            var fixture = await ready.Task.WaitAsync(TimeSpan.FromSeconds(8), cancellationToken);
            window = fixture.Window;
            using var automation = new UIA3Automation();
            var owner = new SemanticActionSession(Environment.ProcessId, () => thread.IsAlive, TimeProvider.System);
            var root = automation.FromHandle(fixture.Root);
            var foreignTarget = new FlaUiSemanticTarget(automation, root, automation.FromHandle(fixture.Foreign));
            Assert.ThrowsExactly<InvalidOperationException>(() => foreignTarget.Observe());
            Assert.ThrowsExactly<InvalidOperationException>(() =>
                new SemanticWindowActionOwner(System.Diagnostics.Process.GetCurrentProcess(),
                    fixture.Root, () => false, TimeProvider.System));
            using var current = System.Diagnostics.Process.GetCurrentProcess();
            SnapshotDto Inspect(BridgeRequest request, CancellationToken cancellation)
            {
                cancellation.ThrowIfCancellationRequested();
                var capture = new UiSnapshotService().CaptureBound(request, automation, root, current.SessionId);
                Assert.IsNull(capture.Snapshot.Screenshot);
                Assert.IsFalse(capture.Snapshot.Elements.Any(element => element.Name == "Foreign fixture button"));
                return owner.PublishCapture(capture);
            }
            using var selectedOwner = officialTunnel
                ? new SemanticWindowActionOwner(System.Diagnostics.Process.GetCurrentProcess(), fixture.Root,
                    () => !cancellationToken.IsCancellationRequested, TimeProvider.System)
                : null;
            // Launch only the checked-in SDK acceptance client. All control
            // targets are owned by this disposable WinForms test process.
            var repo = new DirectoryInfo(AppContext.BaseDirectory);
            while (repo is not null && !File.Exists(Path.Combine(repo.FullName, "package.json"))) repo = repo.Parent;
            Assert.IsNotNull(repo, "Repository root not found.");
            var script = Path.Combine(repo.FullName, "test", "fixtures",
                officialTunnel ? "scoped-computer-official-client.mjs" : "scoped-computer-native-client.mjs");
            Assert.IsTrue(File.Exists(script));
            var config = Directory.CreateTempSubdirectory("rdc-ui-acceptance-");
            try
            {
                var start = new System.Diagnostics.ProcessStartInfo("node.exe")
                {
                    UseShellExecute = false, CreateNoWindow = true,
                    RedirectStandardInput = true, RedirectStandardOutput = true,
                    RedirectStandardError = true, WorkingDirectory = repo.FullName,
                };
                start.ArgumentList.Add("--env-file=test/test.env");
                start.ArgumentList.Add("--import=./test/setup-test-environment.js");
                start.ArgumentList.Add(script);
                start.Environment["DESKTOP_COMMANDER_CONFIG_DIR"] = config.FullName;
                start.Environment["DESKTOP_COMMANDER_DISABLE_TELEMETRY"] = "1";
                using var child = System.Diagnostics.Process.Start(start)!;
                var stderr = child.StandardError.ReadToEndAsync(cancellationToken);
                try
                {
                    var protocol = selectedOwner?.CreateProtocol() ?? new SemanticActionProtocol(Inspect, owner.Execute);
                    new SemanticActionStream(protocol).Serve(child.StandardOutput.BaseStream, child.StandardInput.BaseStream, cancellationToken);
                    child.WaitForExitAsync(cancellationToken).GetAwaiter().GetResult();
                    var diagnostic = stderr.GetAwaiter().GetResult();
                    Assert.AreEqual(0, child.ExitCode, "The real SDK client did not complete its semantic action contract: " + diagnostic);
                }
                finally
                {
                    if (!child.HasExited)
                    {
                        child.Kill(entireProcessTree: true);
                        child.WaitForExitAsync(CancellationToken.None).GetAwaiter().GetResult();
                    }
                }
            }
            finally { config.Delete(recursive: true); }
            clicked.Task.WaitAsync(TimeSpan.FromSeconds(5), cancellationToken).GetAwaiter().GetResult();
            Assert.AreEqual("RDC fixture text", changed.Task.WaitAsync(TimeSpan.FromSeconds(5), cancellationToken).GetAwaiter().GetResult());
            Assert.IsTrue(checkedValue.Task.WaitAsync(TimeSpan.FromSeconds(5), cancellationToken).GetAwaiter().GetResult());
            Assert.AreEqual("Fixture option B", selectedValue.Task.WaitAsync(TimeSpan.FromSeconds(5), cancellationToken).GetAwaiter().GetResult());
        }
        finally
        {
            if (window is not null)
                window.BeginInvoke(window.Close);
            Assert.IsTrue(thread.Join(TimeSpan.FromSeconds(5)), "Fixture UI did not shut down.");
        }
    }
}
