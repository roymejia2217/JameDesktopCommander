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
    [TestCategory("InteractiveDesktop")]
    [Timeout(30000, CooperativeCancellation = true)]
    public async Task RealProviderInvokesAndSetsValueWithoutCoordinateInput()
    {
        using var cancellation = new CancellationTokenSource(TimeSpan.FromSeconds(20));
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
                using var form = new TestForm { Text = "RDC semantic action test fixture", Width = 380, Height = 275 };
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
            SnapshotDto Inspect()
            {
                var capture = new UiSnapshotService().CaptureBound(new BridgeRequest { IncludeScreenshot = false },
                    automation, root, current.SessionId);
                Assert.IsNull(capture.Snapshot.Screenshot);
                Assert.IsFalse(capture.Snapshot.Elements.Any(element => element.Name == "Foreign fixture button"));
                return owner.PublishCapture(capture);
            }
            SemanticActionStatus Act(string name, SemanticActionKind kind, string? value = null)
            {
                var snapshot = Inspect();
                var id = snapshot.Elements.Single(element => element.Name == name).Id;
                return owner.Execute(new(Guid.ParseExact(snapshot.SnapshotId, "N"), id, kind, value), cancellationToken);
            }
            Assert.AreEqual(SemanticActionStatus.Denied, Act("Fixture protected", SemanticActionKind.SetValue, "fixture"));
            Assert.AreEqual(SemanticActionStatus.Applied, Act("Fixture action", SemanticActionKind.Invoke));
            await clicked.Task.WaitAsync(TimeSpan.FromSeconds(5), cancellationToken);
            Assert.AreEqual(SemanticActionStatus.Applied, Act("Fixture text", SemanticActionKind.SetValue, "RDC fixture text"));
            Assert.AreEqual("RDC fixture text", await changed.Task.WaitAsync(TimeSpan.FromSeconds(5), cancellationToken));
            Assert.AreEqual(SemanticActionStatus.Applied, Act("Fixture toggle", SemanticActionKind.Toggle));
            Assert.IsTrue(await checkedValue.Task.WaitAsync(TimeSpan.FromSeconds(5), cancellationToken));
            Assert.AreEqual(SemanticActionStatus.Applied, Act("Fixture option B", SemanticActionKind.Select));
            Assert.AreEqual("Fixture option B", await selectedValue.Task.WaitAsync(TimeSpan.FromSeconds(5), cancellationToken));
        }
        finally
        {
            if (window is not null)
                window.BeginInvoke(window.Close);
            Assert.IsTrue(thread.Join(TimeSpan.FromSeconds(5)), "Fixture UI did not shut down.");
        }
    }
}
