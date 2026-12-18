using System.Diagnostics;
using System.Text;

namespace DWRoot.Win;

public class Form1 : Form
{
    private readonly ComboBox cmbDevices = new() { DropDownStyle = ComboBoxStyle.DropDown, Width = 260 };
    private readonly ComboBox cmbFramework = new() { DropDownStyle = ComboBoxStyle.DropDownList, Width = 180 };
    private readonly TextBox txtWireless = new() { Width = 200, PlaceholderText = "IP:port, e.g. 10.1.1.4:35535" };
    private readonly TextBox txtLog = new() { Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical, Dock = DockStyle.Fill, Font = new Font("Consolas", 9F) };
    private readonly Button btnRefresh = new() { Text = "Refresh", AutoSize = true };
    private readonly Button btnConnect = new() { Text = "Connect wireless", AutoSize = true };
    private readonly Button btnProbe = new() { Text = "Detect exploit", AutoSize = true };
    private readonly Button btnRoot = new() { Text = "Launch ROOT", AutoSize = true, BackColor = Color.MediumSeaGreen, ForeColor = Color.White };
    private readonly CheckBox chkAutoRoot = new() { Text = "Auto re-root on reconnect", AutoSize = true, Padding = new Padding(0, 8, 0, 0) };
    private readonly CheckBox chkKpm = new() { Text = "KPM (experimental)", AutoSize = true, Padding = new Padding(0, 8, 0, 0) };
    private readonly System.Windows.Forms.Timer watchTimer = new() { Interval = 30000 };
    private volatile bool busy;

    public Form1()
    {
        Text = "DWRoot — DirtyWrap / DirtyFrag temporary root";
        Width = 1050; Height = 720;
        cmbFramework.Items.AddRange(new object[] { "SukiSU Nova", "KernelSU" });
        cmbFramework.SelectedIndex = 0;

        var top = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, Padding = new Padding(8) };
        top.Controls.Add(new Label { Text = "ADB device:", AutoSize = true, Padding = new Padding(0, 8, 0, 0) });
        top.Controls.Add(cmbDevices);
        top.Controls.Add(btnRefresh);
        top.Controls.Add(new Label { Text = "  Wireless:", AutoSize = true, Padding = new Padding(0, 8, 0, 0) });
        top.Controls.Add(txtWireless);
        top.Controls.Add(btnConnect);
        top.Controls.Add(new Label { Text = "  SU framework:", AutoSize = true, Padding = new Padding(0, 8, 0, 0) });
        top.Controls.Add(cmbFramework);
        top.Controls.Add(btnProbe);
        top.Controls.Add(btnRoot);
        top.Controls.Add(chkAutoRoot);
        top.Controls.Add(chkKpm);

        var warn = new Label
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            Padding = new Padding(10, 4, 10, 4),
            Text = "Temporary root per boot; no bootloader unlock, no boot image modification. Re-run after reboot. Android app: dw.root."
        };
        Controls.Add(txtLog);
        Controls.Add(warn);
        Controls.Add(top);
        txtLog.Dock = DockStyle.Fill;
        warn.SendToBack(); top.SendToBack();

        btnRefresh.Click += (_, _) => RefreshDevices();
        btnConnect.Click += (_, _) => RunAdb("connect " + txtWireless.Text.Trim());
        btnProbe.Click += (_, _) => RunCli(true);
        btnRoot.Click += (_, _) => RunCli(false);
        Shown += (_, _) => RefreshDevices();
        watchTimer.Tick += (_, _) =>
        {
            if (!chkAutoRoot.Checked || busy || string.IsNullOrEmpty(SelectedDevice)) return;
            var check = RunProcess("adb", $"-s {SelectedDevice} shell /system/bin/su -c id", false);
            // If it is rooted, do nothing. Offline / fresh boot / not rooted -> rerun.
            if (!check.Contains("uid=0")) RunCli(false);
        };
        chkAutoRoot.CheckedChanged += (_, _) => watchTimer.Enabled = chkAutoRoot.Checked;
        FormClosed += (_, _) => watchTimer.Dispose();
    }

    private string CliPath => Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "tools", "dwroot-cli.ps1"));

    private void RefreshDevices()
    {
        cmbDevices.Items.Clear();
        var r = RunProcess("adb", "devices", false);
        foreach (var line in r.Split('\n', StringSplitOptions.RemoveEmptyEntries).Skip(1))
        {
            var serial = line.Trim().Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries).FirstOrDefault();
            if (!string.IsNullOrEmpty(serial) && !line.Contains("offline") && !line.Contains("unauthorized"))
                cmbDevices.Items.Add(serial);
        }
        if (cmbDevices.Items.Count > 0) cmbDevices.SelectedIndex = 0;
        Log(r);
    }

    private string SelectedDevice => txtWireless.Text.Trim().Length > 0 && cmbDevices.Text.Length == 0
        ? txtWireless.Text.Trim()
        : cmbDevices.Text.Trim();

    private void RunCli(bool probe)
    {
        if (busy) return;
        var dev = SelectedDevice;
        if (string.IsNullOrEmpty(dev)) { Log("Select or connect a device first."); return; }
        var fw = cmbFramework.SelectedIndex == 0 ? "sukisu" : "kernelsu";
        var args = $"-ExecutionPolicy Bypass -File \"{CliPath}\" -Serial {dev} -Framework {fw}" + (probe ? " -ProbeOnly" : "") + (chkKpm.Checked && !probe ? " -Kpm" : "");
        Toggle(false);
        busy = true;
        Task.Run(() =>
        {
            try { RunProcess("powershell", args); }
            finally { busy = false; }
            Invoke(() => { Toggle(true); RefreshDevices(); });
        });
    }

    private void RunAdb(string args)
    {
        Task.Run(() => { RunProcess("adb", args); Invoke(RefreshDevices); });
    }

    private void Toggle(bool enabled)
    {
        btnRoot.Enabled = btnProbe.Enabled = btnRefresh.Enabled = btnConnect.Enabled = enabled;
    }

    private string RunProcess(string exe, string args, bool echo = true)
    {
        try
        {
            if (echo) Log($"> {exe} {args}");
            var psi = new ProcessStartInfo(exe, args)
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
                StandardOutputEncoding = Encoding.UTF8,
                StandardErrorEncoding = Encoding.UTF8
            };
            using var p = Process.Start(psi)!;
            var output = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
            p.WaitForExit();
            Log(output);
            return output;
        }
        catch (Exception e) { Log(e.ToString()); return e.Message; }
    }

    private void Log(string message)
    {
        if (InvokeRequired) { BeginInvoke(() => Log(message)); return; }
        txtLog.AppendText(message + (message.EndsWith("\n") ? "" : Environment.NewLine));
    }
}
