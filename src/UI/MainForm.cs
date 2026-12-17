using System;
using System.Collections.Generic;
using System.Drawing;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using CheckpointBlocker.Models;
using CheckpointBlocker.Services;

namespace CheckpointBlocker.UI
{
    public class MainForm : Form
    {
        private readonly ConfigStorage _configStorage;
        private readonly BlockWorkflowService _workflowService;
        private CancellationTokenSource _cts;
        private bool _isBusy;
        private bool _revertingIp;
        private string _acceptedIpText;

        private TextBox _txtIpAddress;
        private Button _btnAdd;
        private Button _btnRemove;
        private ProgressBar _progressBar;
        private Label _lblStatus;
        private RichTextBox _rtbLog;

        public MainForm()
        {
            _configStorage = new ConfigStorage();
            _workflowService = new BlockWorkflowService();
            _acceptedIpText = string.Empty;

            InitializeUi();
            AppendLog(
                string.Format(
                    "Сервер {0}. Группа «{1}». Политика {2} → {3}. Нельзя вводить: {4}.",
                    AppConfig.FixedServerUrl,
                    AppConfig.FixedGroupName,
                    AppConfig.FixedPolicyPackage,
                    AppConfig.FixedPolicyTarget,
                    string.Join(", ", AppConfig.ForbiddenAddresses)),
                LogLevel.Info);
        }

        private void InitializeUi()
        {
            Text = "Заслон";
            try
            {
                Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath);
            }
            catch
            {
            }
            StartPosition = FormStartPosition.CenterScreen;
            Size = new Size(720, 560);
            MinimumSize = new Size(640, 480);
            Font = new Font("Segoe UI", 9.25f, FontStyle.Regular, GraphicsUnit.Point);
            BackColor = Color.FromArgb(245, 247, 250);

            var root = new TableLayoutPanel();
            root.Dock = DockStyle.Fill;
            root.Padding = new Padding(12);
            root.ColumnCount = 1;
            root.RowCount = 4;
            root.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
            root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            root.RowStyles.Add(new RowStyle(SizeType.Percent, 100f));

            root.Controls.Add(BuildInputGroup(), 0, 0);
            root.Controls.Add(BuildActions(), 0, 1);
            root.Controls.Add(BuildProgress(), 0, 2);
            root.Controls.Add(BuildLog(), 0, 3);
            Controls.Add(root);

            FormClosing += OnFormClosing;
        }

        private Control BuildInputGroup()
        {
            var grp = new GroupBox();
            grp.Text = "Блокировка адреса";
            grp.Dock = DockStyle.Fill;
            grp.AutoSize = true;
            grp.Padding = new Padding(10, 6, 10, 8);
            grp.BackColor = Color.White;

            var grid = new TableLayoutPanel();
            grid.Dock = DockStyle.Fill;
            grid.AutoSize = true;
            grid.ColumnCount = 2;
            grid.RowCount = 2;
            grid.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 110f));
            grid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));

            grid.Controls.Add(CreateLabel("IP-адрес:"), 0, 0);
            _txtIpAddress = new TextBox();
            _txtIpAddress.Dock = DockStyle.Fill;
            _txtIpAddress.Font = new Font("Consolas", 11f);
            _txtIpAddress.TextChanged += OnIpTextChanged;
            grid.Controls.Add(_txtIpAddress, 1, 0);

            var hint = new Label();
            hint.AutoSize = true;
            hint.Dock = DockStyle.Fill;
            hint.ForeColor = Color.FromArgb(70, 85, 105);
            hint.Margin = new Padding(3, 8, 3, 2);
            hint.Text = string.Format(
                "Сервер {0}, группа «{1}», политика {2} на {3}. Нельзя вводить: {4}.",
                "172.17.0.12",
                AppConfig.FixedGroupName,
                AppConfig.FixedPolicyPackage,
                AppConfig.FixedPolicyTarget,
                string.Join(", ", AppConfig.ForbiddenAddresses));
            grid.Controls.Add(hint, 0, 1);
            grid.SetColumnSpan(hint, 2);

            grp.Controls.Add(grid);
            return grp;
        }

        private Control BuildActions()
        {
            var panel = new TableLayoutPanel();
            panel.Dock = DockStyle.Fill;
            panel.AutoSize = true;
            panel.ColumnCount = 2;
            panel.RowCount = 1;
            panel.Margin = new Padding(0, 10, 0, 4);
            panel.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 50f));
            panel.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 50f));

            _btnAdd = new Button();
            _btnAdd.Text = "Добавить в группу и установить политику";
            _btnAdd.Dock = DockStyle.Fill;
            _btnAdd.Height = 40;
            _btnAdd.Margin = new Padding(0, 3, 4, 3);
            _btnAdd.BackColor = Color.FromArgb(0, 103, 192);
            _btnAdd.ForeColor = Color.White;
            _btnAdd.FlatStyle = FlatStyle.Flat;
            _btnAdd.FlatAppearance.BorderSize = 0;
            _btnAdd.Font = new Font("Segoe UI", 9.5f, FontStyle.Bold);
            _btnAdd.Click += OnAddClick;
            panel.Controls.Add(_btnAdd, 0, 0);

            _btnRemove = new Button();
            _btnRemove.Text = "Удалить из группы и установить политику";
            _btnRemove.Dock = DockStyle.Fill;
            _btnRemove.Height = 40;
            _btnRemove.Margin = new Padding(4, 3, 0, 3);
            _btnRemove.BackColor = Color.FromArgb(153, 27, 27);
            _btnRemove.ForeColor = Color.White;
            _btnRemove.FlatStyle = FlatStyle.Flat;
            _btnRemove.FlatAppearance.BorderSize = 0;
            _btnRemove.Font = new Font("Segoe UI", 9.5f, FontStyle.Bold);
            _btnRemove.Click += OnRemoveClick;
            panel.Controls.Add(_btnRemove, 1, 0);

            return panel;
        }

        private Control BuildProgress()
        {
            var panel = new TableLayoutPanel();
            panel.Dock = DockStyle.Fill;
            panel.AutoSize = true;
            panel.ColumnCount = 1;
            panel.RowCount = 2;
            panel.Margin = new Padding(0, 2, 0, 6);
            panel.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
            panel.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            panel.RowStyles.Add(new RowStyle(SizeType.AutoSize));

            _lblStatus = new Label();
            _lblStatus.Text = "Готово";
            _lblStatus.Dock = DockStyle.Fill;
            _lblStatus.AutoSize = true;
            _lblStatus.TextAlign = ContentAlignment.MiddleLeft;
            _lblStatus.ForeColor = Color.FromArgb(60, 70, 85);
            _lblStatus.Margin = new Padding(0, 0, 0, 4);
            panel.Controls.Add(_lblStatus, 0, 0);

            _progressBar = new ProgressBar();
            _progressBar.Dock = DockStyle.Fill;
            _progressBar.Height = 22;
            _progressBar.Minimum = 0;
            _progressBar.Maximum = 100;
            panel.Controls.Add(_progressBar, 0, 1);
            return panel;
        }

        private Control BuildLog()
        {
            var grp = new GroupBox();
            grp.Text = "Журнал";
            grp.Dock = DockStyle.Fill;
            grp.Padding = new Padding(8, 4, 8, 8);
            grp.BackColor = Color.White;

            _rtbLog = new RichTextBox();
            _rtbLog.Dock = DockStyle.Fill;
            _rtbLog.ReadOnly = true;
            _rtbLog.BackColor = Color.FromArgb(24, 28, 34);
            _rtbLog.ForeColor = Color.FromArgb(225, 232, 240);
            _rtbLog.Font = new Font("Consolas", 9.25f);
            _rtbLog.BorderStyle = BorderStyle.None;
            grp.Controls.Add(_rtbLog);
            return grp;
        }

        private static Label CreateLabel(string text)
        {
            var lbl = new Label();
            lbl.Text = text;
            lbl.TextAlign = ContentAlignment.MiddleLeft;
            lbl.Dock = DockStyle.Fill;
            lbl.Margin = new Padding(0, 4, 6, 4);
            return lbl;
        }

        private void OnIpTextChanged(object sender, EventArgs e)
        {
            if (_revertingIp)
            {
                return;
            }

            string blockedAddress = IpInputParser.FindForbiddenAddress(_txtIpAddress.Text);
            if (blockedAddress != null)
            {
                _revertingIp = true;
                _txtIpAddress.Text = _acceptedIpText;
                _txtIpAddress.SelectionStart = _txtIpAddress.Text.Length;
                _revertingIp = false;
                string message = "Адрес " + blockedAddress + " вводить нельзя.";
                _lblStatus.Text = message;
                AppendLog(message, LogLevel.Warning);
                return;
            }

            _acceptedIpText = _txtIpAddress.Text;
        }

        private async void OnAddClick(object sender, EventArgs e)
        {
            await RunActionAsync(WorkflowAction.AddToGroup);
        }

        private async void OnRemoveClick(object sender, EventArgs e)
        {
            await RunActionAsync(WorkflowAction.RemoveFromGroup);
        }

        private async Task RunActionAsync(WorkflowAction action)
        {
            if (_isBusy)
            {
                return;
            }

            IpParseResult parsed = IpInputParser.Parse(_txtIpAddress.Text);
            if (IpInputParser.ContainsForbiddenAddress(_txtIpAddress.Text))
            {
                MessageBox.Show(
                    this,
                    "Адрес " + IpInputParser.FindForbiddenAddress(_txtIpAddress.Text) + " вводить нельзя.",
                    "Запрещённый адрес",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Warning);
                return;
            }

            if (parsed.InvalidTokens.Count > 0 || parsed.ValidIps.Count != 1)
            {
                MessageBox.Show(
                    this,
                    "Введите один корректный IP-адрес.",
                    "Проверьте адрес",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Warning);
                return;
            }

            AppConfig cfg = BuildConfig();
            var request = new BlockWorkflowRequest();
            request.Config = cfg;
            request.Action = action;
            request.IpAddresses = parsed.ValidIps;

            List<string> errors = BlockWorkflowService.ValidateRequest(request);
            if (errors.Count > 0)
            {
                string msg = string.Join(Environment.NewLine, errors.ToArray());
                AppendLog(msg, LogLevel.Error);
                MessageBox.Show(this, msg, "Проверьте параметры", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            SaveConfigQuietly(cfg);
            _cts = new CancellationTokenSource();
            _progressBar.Value = 0;
            SetBusy(true);
            AppendLog("------------------------------------------------------------", LogLevel.Info);

            try
            {
                BlockWorkflowResult result = await _workflowService.ExecuteAsync(
                    request,
                    CreateProgressReporter(),
                    _cts.Token);
                _progressBar.Value = 100;
                if (result.NoChanges)
                {
                    _lblStatus.Text = "Без изменений";
                    AppendLog(result.Summary, LogLevel.Warning);
                }
                else
                {
                    _lblStatus.Text = "Выполнено";
                    AppendLog(result.Summary, result.PartiallySucceeded ? LogLevel.Warning : LogLevel.Success);
                }
            }
            catch (OperationCanceledException)
            {
                AppendLog("Операция прервана.", LogLevel.Warning);
                _lblStatus.Text = "Прервано";
            }
            catch (CheckpointApiException apiEx)
            {
                AppendLog(
                    string.Format("Ошибка Check Point API [{0}] (HTTP {1}): {2}", apiEx.Command, apiEx.StatusCode, apiEx.Message),
                    LogLevel.Error);
                _lblStatus.Text = "Ошибка API";
            }
            catch (Exception ex)
            {
                AppendLog("Ошибка выполнения: " + ex.Message, LogLevel.Error);
                _lblStatus.Text = "Ошибка";
            }
            finally
            {
                if (_cts != null)
                {
                    _cts.Dispose();
                    _cts = null;
                }
                SetBusy(false);
            }
        }

        private AppConfig BuildConfig()
        {
            AppConfig cfg = _configStorage.Load();
            cfg.ApplyFixedTarget();
            return cfg;
        }

        private void SetBusy(bool busy)
        {
            _isBusy = busy;
            _btnAdd.Enabled = !busy;
            _btnRemove.Enabled = !busy;
            _txtIpAddress.Enabled = !busy;
            if (busy)
            {
                _lblStatus.Text = "Выполнение...";
            }
        }

        private IProgress<WorkflowProgress> CreateProgressReporter()
        {
            return new Progress<WorkflowProgress>(delegate(WorkflowProgress p)
            {
                if (p == null)
                {
                    return;
                }
                if (!string.IsNullOrEmpty(p.Message))
                {
                    AppendLog(p.Message, p.Level);
                }
                if (p.Percent.HasValue)
                {
                    int val = p.Percent.Value;
                    if (val < 0)
                    {
                        val = 0;
                    }
                    if (val > 100)
                    {
                        val = 100;
                    }
                    _progressBar.Value = val;
                }
                if (!string.IsNullOrEmpty(p.StepTitle))
                {
                    _lblStatus.Text = p.StepTitle;
                }
            });
        }

        private void AppendLog(string message, LogLevel level)
        {
            if (InvokeRequired)
            {
                BeginInvoke(new Action<string, LogLevel>(AppendLog), message, level);
                return;
            }

            string timestamp = DateTime.Now.ToString("HH:mm:ss");
            string prefix;
            Color color;
            switch (level)
            {
                case LogLevel.Success:
                    prefix = "OK  ";
                    color = Color.FromArgb(110, 231, 183);
                    break;
                case LogLevel.Warning:
                    prefix = "WARN";
                    color = Color.FromArgb(252, 211, 77);
                    break;
                case LogLevel.Error:
                    prefix = "ERR ";
                    color = Color.FromArgb(252, 165, 165);
                    break;
                default:
                    prefix = "INFO";
                    color = Color.FromArgb(203, 213, 225);
                    break;
            }

            _rtbLog.SelectionStart = _rtbLog.TextLength;
            _rtbLog.SelectionLength = 0;
            _rtbLog.SelectionColor = Color.FromArgb(120, 134, 154);
            _rtbLog.AppendText("[" + timestamp + "] ");
            _rtbLog.SelectionColor = color;
            _rtbLog.AppendText(prefix + " | " + message + Environment.NewLine);
            _rtbLog.ScrollToCaret();
        }

        private void SaveConfigQuietly(AppConfig cfg)
        {
            try
            {
                _configStorage.Save(cfg);
            }
            catch
            {
            }
        }

        private void OnFormClosing(object sender, FormClosingEventArgs e)
        {
            if (_cts != null)
            {
                _cts.Cancel();
            }
            SaveConfigQuietly(BuildConfig());
        }
    }
}
