using System.Diagnostics;
using System.Drawing;
using System.Reflection;
using System.Text;
using System.Windows.Forms;

namespace OLA.Desktop;

internal static class Program
{
    internal static bool TryGetReleaseSha(out string releaseSha)
    {
        releaseSha = Assembly.GetExecutingAssembly()
            .GetCustomAttributes<AssemblyMetadataAttribute>()
            .FirstOrDefault(attribute => attribute.Key == "OLAReleaseSha")?.Value ?? string.Empty;
        return releaseSha.Length == 40
            && releaseSha.All(character =>
                (character >= '0' && character <= '9')
                || (character >= 'a' && character <= 'f'));
    }

    [STAThread]
    private static void Main(string[] args)
    {
        if (args.Contains("--self-test", StringComparer.OrdinalIgnoreCase))
        {
            using Stream? stream = Assembly.GetExecutingAssembly()
                .GetManifestResourceStream("OLA-Desktop.ps1");
            Environment.ExitCode = stream is null || !TryGetReleaseSha(out _) ? 10 : 0;
            return;
        }

        ApplicationConfiguration.Initialize();
        Application.Run(new LauncherForm(args));
    }
}

internal sealed class LauncherForm : Form
{
    private const int MaxLogCharacters = 120_000;

    private readonly TextBox _log = new()
    {
        Multiline = true,
        ReadOnly = true,
        ScrollBars = ScrollBars.Vertical,
        Dock = DockStyle.Fill,
        Font = new Font("Consolas", 9F),
        WordWrap = false
    };

    private readonly Label _status = new()
    {
        AutoSize = true,
        Text = "Przygotowuję uruchomienie OLA...",
        Dock = DockStyle.Fill
    };

    private readonly Button _closeButton = new()
    {
        Text = "Zamknij",
        AutoSize = true,
        Enabled = false,
        Anchor = AnchorStyles.Right | AnchorStyles.Bottom
    };

    private Process? _process;
    private readonly string[] _arguments;
    private string? _tempRoot;

    public LauncherForm(string[] args)
    {
        _arguments = args;
        Text = "OLA di-OS";
        Width = 820;
        Height = 560;
        MinimumSize = new Size(640, 420);
        StartPosition = FormStartPosition.CenterScreen;

        var header = new Panel { Dock = DockStyle.Top, Height = 48, Padding = new Padding(12, 12, 12, 4) };
        header.Controls.Add(_status);

        var footer = new FlowLayoutPanel
        {
            Dock = DockStyle.Bottom,
            Height = 48,
            FlowDirection = FlowDirection.RightToLeft,
            Padding = new Padding(8)
        };
        var copyButton = new Button { Text = "Kopiuj log", AutoSize = true };
        copyButton.Click += (_, _) =>
        {
            if (!string.IsNullOrWhiteSpace(_log.Text))
                Clipboard.SetText(_log.Text);
        };
        _closeButton.Click += (_, _) => Close();
        footer.Controls.Add(_closeButton);
        footer.Controls.Add(copyButton);

        Controls.Add(_log);
        Controls.Add(footer);
        Controls.Add(header);

        Shown += (_, _) => StartEmbeddedScript();
        FormClosing += (_, _) =>
        {
            if (_process is { HasExited: false })
            {
                try { _process.Kill(entireProcessTree: true); }
                catch { /* The process may already be exiting. */ }
            }
        };
    }

    private void StartEmbeddedScript()
    {
        try
        {
            _tempRoot = Path.Combine(
                Path.GetTempPath(),
                "OLA-di-OS-Launcher",
                Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(_tempRoot);

            var scriptPath = Path.Combine(_tempRoot, "OLA-Desktop.ps1");
            using Stream? source = Assembly.GetExecutingAssembly()
                .GetManifestResourceStream("OLA-Desktop.ps1");
            if (source is null)
                throw new InvalidOperationException("Embedded OLA launcher script is missing.");

            using (var reader = new StreamReader(source, Encoding.UTF8, detectEncodingFromByteOrderMarks: true))
            {
                string scriptText = reader.ReadToEnd();
                File.WriteAllText(
                    scriptPath,
                    scriptText,
                    new UTF8Encoding(encoderShouldEmitUTF8Identifier: true));
            }

            var executable = Environment.ProcessPath
                ?? Process.GetCurrentProcess().MainModule?.FileName
                ?? throw new InvalidOperationException("Could not identify the launcher executable.");

            if (!Program.TryGetReleaseSha(out var releaseSha))
                throw new InvalidOperationException("The launcher is missing a pinned 40-character release source SHA.");

            var startInfo = new ProcessStartInfo
            {
                FileName = "powershell.exe",
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                WorkingDirectory = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData)
            };
            startInfo.ArgumentList.Add("-NoLogo");
            startInfo.ArgumentList.Add("-NoProfile");
            startInfo.ArgumentList.Add("-NonInteractive");
            startInfo.ArgumentList.Add("-ExecutionPolicy");
            startInfo.ArgumentList.Add("Bypass");
            startInfo.ArgumentList.Add("-File");
            startInfo.ArgumentList.Add(scriptPath);
            startInfo.Environment["OLA_LAUNCHER_EXE"] = executable;
            startInfo.Environment["OLA_LAUNCHER_RELEASE_SHA"] = releaseSha;
            startInfo.Environment["OLA_DESKTOP_ACTION"] = _arguments.FirstOrDefault() ?? "--open";

            _process = new Process { StartInfo = startInfo, EnableRaisingEvents = true };
            _process.OutputDataReceived += (_, e) => AppendLog(e.Data);
            _process.ErrorDataReceived += (_, e) => AppendLog(e.Data);
            _process.Exited += (_, _) => OnProcessExited();

            _process.Start();
            _process.BeginOutputReadLine();
            _process.BeginErrorReadLine();
            AppendLog("[OLA] Proces startowy uruchomiony.");
        }
        catch (Exception ex)
        {
            AppendLog("[BLOCKED] " + ex.Message);
            Complete(false, -1);
        }
    }

    private void AppendLog(string? line)
    {
        if (string.IsNullOrEmpty(line) || IsDisposed)
            return;

        if (InvokeRequired)
        {
            try { BeginInvoke(new Action(() => AppendLog(line))); }
            catch (InvalidOperationException) { }
            return;
        }
        _log.AppendText(line + Environment.NewLine);
        if (_log.TextLength > MaxLogCharacters)
        {
            var overflow = _log.TextLength - MaxLogCharacters;
            var currentText = _log.Text;
            var nextLine = currentText.IndexOf('\n', overflow);
            var removeLength = nextLine >= 0 ? nextLine + 1 : overflow;
            _log.Select(0, removeLength);
            _log.SelectedText = string.Empty;
        }
        _log.SelectionStart = _log.TextLength;
        _log.ScrollToCaret();
    }

    private void OnProcessExited()
    {
        try { _process?.WaitForExit(); } catch { }
        int exitCode;
        try { exitCode = _process?.ExitCode ?? -1; }
        catch { exitCode = -1; }

        if (InvokeRequired)
        {
            try { BeginInvoke(new Action(() => Complete(exitCode == 0, exitCode))); }
            catch (InvalidOperationException) { }
        }
        else
        {
            Complete(exitCode == 0, exitCode);
        }
    }

    private void Complete(bool success, int exitCode)
    {
        if (IsDisposed)
            return;

        _status.Text = success
            ? "OLA została uruchomiona. Panel otwiera się w przeglądarce."
            : $"Uruchomienie zablokowane (kod {exitCode}). Szczegóły są w logu poniżej.";
        _closeButton.Enabled = true;
        if (_process is not null)
        {
            _process.Dispose();
            _process = null;
        }
        if (success)
        {
            var timer = new System.Windows.Forms.Timer { Interval = 1200 };
            timer.Tick += (_, _) =>
            {
                timer.Stop();
                timer.Dispose();
                if (!IsDisposed) Close();
            };
            timer.Start();
        }
        if (!string.IsNullOrEmpty(_tempRoot))
        {
            try { Directory.Delete(_tempRoot, recursive: true); }
            catch { /* Temporary files are non-secret and may still be locked by AV. */ }
            _tempRoot = null;
        }
    }
}
