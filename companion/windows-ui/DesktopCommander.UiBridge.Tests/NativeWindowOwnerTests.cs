using System.Diagnostics;
using FlaUI.UIA3;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using System.Windows.Forms;

namespace DesktopCommander.UiBridge.Tests;

[TestClass]
public sealed class NativeWindowOwnerTests
{
    // Only these disposable test windows are ever activated. No SendKeys,
    // foreground-stealing workaround, existing user application or raw input.
    [TestMethod]
    [TestCategory("InteractiveDesktop")]
    [Timeout(30000, CooperativeCancellation = true)]
    public async Task SelectedForegroundWindowOwnsActionsAndLosesAuthorityOnSwitch()
    {
        using var cancellation = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var signal = cancellation.Token;
        Assert.IsTrue(Environment.UserInteractive);
        var ready = new TaskCompletionSource<(Form Main, Form Other, nint Root)>(
            TaskCreationOptions.RunContinuationsAsynchronously);
        var focused = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var expanded = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var collapsed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var thread = new Thread(() =>
        {
            try
            {
                using var main = new Form { Text = "RDC selected window test", Width = 480, Height = 360 };
                using var other = new Form { Text = "RDC alternate test window", Width = 260, Height = 130 };
                var edit = new TextBox { AccessibleName = "Fixture focus", Left = 8, Top = 8, Width = 220 };
                var tree = new TreeView { AccessibleName = "Fixture tree", Left = 8, Top = 46, Width = 360, Height = 180 };
                var node = tree.Nodes.Add("Fixture branch");
                node.Nodes.Add("Fixture child");
                for (int i = 0; i < 30; i++) tree.Nodes.Add($"Fixture item {i:D2}");
                var button = new Button { Text = "Fixture initial", Left = 8, Top = 240, Width = 180 };
                main.Controls.AddRange([edit, tree, button]);
                main.ActiveControl = button;
                edit.Enter += (_, _) => focused.TrySetResult();
                tree.AfterExpand += (_, args) => { if (args.Node == node) expanded.TrySetResult(); };
                tree.AfterCollapse += (_, args) => { if (args.Node == node) collapsed.TrySetResult(); };
                main.Shown += (_, _) => ready.TrySetResult((main, other, main.Handle));
                Application.Run(main);
            }
            catch (Exception error) { ready.TrySetException(error); }
        }) { IsBackground = true };
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        Form? window = null;
        try
        {
            var fixture = await ready.Task.WaitAsync(TimeSpan.FromSeconds(8), signal);
            window = fixture.Main;
            // Keep all UIA calls on this worker; wait for test events without
            // moving the owner to a continuation on another thread.
            using var owner = new SemanticWindowActionOwner(Process.GetCurrentProcess(), fixture.Root,
                () => true, TimeProvider.System);
            var request = new BridgeRequest { IncludeScreenshot = false, MaxElements = 200 };
            SemanticActionRequest Target(string name, SemanticActionKind kind)
            {
                var snap = owner.Capture(request, signal);
                Assert.IsNull(snap.Screenshot);
                var element = snap.Elements.Single(e => e.Name == name);
                return new(Guid.ParseExact(snap.SnapshotId, "N"), element.Id, kind);
            }
            Assert.AreEqual(SemanticActionStatus.Applied, owner.Execute(Target("Fixture focus", SemanticActionKind.Focus), signal), "focus");
            focused.Task.WaitAsync(TimeSpan.FromSeconds(3), signal).GetAwaiter().GetResult();
            Assert.AreEqual(SemanticActionStatus.Applied, owner.Execute(Target("Fixture branch", SemanticActionKind.Expand), signal), "expand");
            expanded.Task.WaitAsync(TimeSpan.FromSeconds(3), signal).GetAwaiter().GetResult();
            Assert.AreEqual(SemanticActionStatus.Applied, owner.Execute(Target("Fixture branch", SemanticActionKind.Collapse), signal), "collapse");
            collapsed.Task.WaitAsync(TimeSpan.FromSeconds(3), signal).GetAwaiter().GetResult();
            var offscreen = Target("Fixture item 29", SemanticActionKind.ScrollIntoView);
            Assert.AreEqual(SemanticActionStatus.Applied, owner.Execute(offscreen, signal), "scroll");
            var visible = owner.Capture(request, signal).Elements.Single(e => e.Name == "Fixture item 29");
            Assert.IsFalse(visible.Offscreen, "native ScrollItem must reveal the target");
            var beforeSwitch = Target("Fixture initial", SemanticActionKind.Invoke);
            fixture.Main.Invoke(() => { fixture.Other.Show(); fixture.Other.Activate(); });
            Assert.AreEqual(SemanticActionStatus.Denied, owner.Execute(beforeSwitch, signal));
            fixture.Main.Invoke(fixture.Main.Activate);
            Assert.ThrowsExactly<InvalidOperationException>(() => owner.Capture(request, signal));
        }
        finally
        {
            if (window is not null) window.BeginInvoke(window.Close);
            Assert.IsTrue(thread.Join(TimeSpan.FromSeconds(5)), "Fixture UI did not shut down.");
        }
    }
}
