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

        // Connection controls
        private TextBox _txtServerUrl;
        private TextBox _txtDomain;
        private RadioButton _rbApiKey;
        private RadioButton _rbUserPass;
        private Label _lblApiKey;
        private TextBox _txtApiKey;
        private Button _btnToggleApiKey;
        private Label _lblUsername;
        private TextBox _txtUsername;
        private Label _lblPassword;
        private TextBox _txtPassword;
        private CheckBox _chkIgnoreSsl;
        private Button _btnTestConnection;
        private Button _btnLoadObjects;

        // Host & Group controls
        private TextBox _txtIpAddresses;
        private ComboBox _cmbGroupName;
        private TextBox _txtHostPrefix;
        private TextBox _txtComment;
        private CheckBox _chkAddExisting;
        private CheckBox _chkIgnoreWarnings;

        // Policy controls
        private CheckBox _chkInstallPolicy;
        private ComboBox _cmbPolicyPackage;
        private ComboBox _cmbTargets;
        private CheckBox _chkPolicyAccess;
        private CheckBox _chkPolicyThreat;
        private CheckBox _chkPolicyQos;
        private Label _lblWorkflowHint;

        // Action & status controls
        private Button _btnExecute;
        private Button _btnCancel;
        private Button _btnSaveConfig;
        private ProgressBar _progressBar;
        private Label _lblStatus;

        // Log controls
        private RichTextBox _rtbLog;
        private Button _btnCopyLog;
        private Button _btnClearLog;

        public MainForm()
        {
            _configStorage = new ConfigStorage();
            _workflowService = new BlockWorkflowService();

            InitializeUi();
            LoadConfigToUi(_configStorage.Load());
            UpdateAuthModeControls();
            UpdatePolicyControlsState();
            AppendLog("Приложение готово к работе. Настройки загружены из " + _configStorage.ConfigPath, LogLevel.Info);
        }

        private void InitializeUi()
        {
            Text = "Check Point IP Blocker — Управление группами и публикация политики";
            StartPosition = FormStartPosition.CenterScreen;
            Size = new Size(920, 780);
            MinimumSize = new Size(820, 700);
            Font = new Font("Segoe UI", 9.25f, FontStyle.Regular, GraphicsUnit.Point);
            BackColor = Color.FromArgb(245, 247, 250);

            var root = new TableLayoutPanel();
            root.Dock = DockStyle.Fill;
            root.Padding = new Padding(12);
            root.ColumnCount = 1;
            root.RowCount = 5;
            root.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
            root.RowStyles.Add(new RowStyle(SizeType.AutoSize)); // Connection
            root.RowStyles.Add(new RowStyle(SizeType.AutoSize)); // Host & Policy side-by-side
            root.RowStyles.Add(new RowStyle(SizeType.AutoSize)); // Actions
            root.RowStyles.Add(new RowStyle(SizeType.AutoSize)); // Progress
            root.RowStyles.Add(new RowStyle(SizeType.Percent, 100f)); // Log

            root.Controls.Add(BuildConnectionGroup(), 0, 0);
            root.Controls.Add(BuildMiddlePanel(), 0, 1);
            root.Controls.Add(BuildActionsPanel(), 0, 2);
            root.Controls.Add(BuildProgressPanel(), 0, 3);
            root.Controls.Add(BuildLogGroup(), 0, 4);

            Controls.Add(root);

            FormClosing += OnFormClosing;
        }

        private Control BuildConnectionGroup()
        {
            var grp = new GroupBox();
            grp.Text = "1. Подключение к Check Point Management Server";
            grp.Dock = DockStyle.Fill;
            grp.AutoSize = true;
            grp.Padding = new Padding(10, 6, 10, 8);
            grp.BackColor = Color.White;

            var grid = new TableLayoutPanel();
            grid.Dock = DockStyle.Fill;
            grid.AutoSize = true;
            grid.ColumnCount = 6;
            grid.RowCount = 4;
            grid.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 115f));
            grid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 45f));
            grid.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 70f));
            grid.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 90f));
            grid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 35f));
            grid.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 165f));

            // Row 0: Server URL + Domain
            grid.Controls.Add(CreateFieldLabel("Адрес сервера:"), 0, 0);
            _txtServerUrl = new TextBox();
            _txtServerUrl.Dock = DockStyle.Fill;
            grid.Controls.Add(_txtServerUrl, 1, 0);
            grid.SetColumnSpan(_txtServerUrl, 2);

            grid.Controls.Add(CreateFieldLabel("Domain (MDS):"), 3, 0);
            _txtDomain = new TextBox();
            _txtDomain.Dock = DockStyle.Fill;
            grid.Controls.Add(_txtDomain, 4, 0);

            _btnTestConnection = new Button();
            _btnTestConnection.Text = "Проверить связь";
            _btnTestConnection.Dock = DockStyle.Fill;
            _btnTestConnection.Height = 27;
            _btnTestConnection.Click += OnTestConnectionClick;
            grid.Controls.Add(_btnTestConnection, 5, 0);

            // Row 1: Auth mode selector + Load Objects button
            grid.Controls.Add(CreateFieldLabel("Авторизация:"), 0, 1);
            var authFlow = new FlowLayoutPanel();
            authFlow.Dock = DockStyle.Fill;
            authFlow.AutoSize = true;
            authFlow.WrapContents = false;
            authFlow.Margin = new Padding(0, 3, 0, 0);

            _rbApiKey = new RadioButton();
            _rbApiKey.Text = "API-ключ (api-key)";
            _rbApiKey.AutoSize = true;
            _rbApiKey.Checked = true;
            _rbApiKey.CheckedChanged += delegate { UpdateAuthModeControls(); };

            _rbUserPass = new RadioButton();
            _rbUserPass.Text = "Логин и пароль";
            _rbUserPass.AutoSize = true;
            _rbUserPass.Margin = new Padding(16, 3, 0, 0);
            _rbUserPass.CheckedChanged += delegate { UpdateAuthModeControls(); };

            authFlow.Controls.Add(_rbApiKey);
            authFlow.Controls.Add(_rbUserPass);
            grid.Controls.Add(authFlow, 1, 1);
            grid.SetColumnSpan(authFlow, 4);

            _btnLoadObjects = new Button();
            _btnLoadObjects.Text = "Загрузить объекты";
            _btnLoadObjects.Dock = DockStyle.Fill;
            _btnLoadObjects.Height = 27;
            _btnLoadObjects.Click += OnLoadObjectsClick;
            grid.Controls.Add(_btnLoadObjects, 5, 1);

            // Row 2: Credentials inputs (API key or Username/Password)
            _lblApiKey = CreateFieldLabel("API-ключ:");
            grid.Controls.Add(_lblApiKey, 0, 2);

            _txtApiKey = new TextBox();
            _txtApiKey.Dock = DockStyle.Fill;
            _txtApiKey.UseSystemPasswordChar = true;
            grid.Controls.Add(_txtApiKey, 1, 2);

            _btnToggleApiKey = new Button();
            _btnToggleApiKey.Text = "Показать";
            _btnToggleApiKey.Dock = DockStyle.Fill;
            _btnToggleApiKey.Height = 25;
            _btnToggleApiKey.Click += delegate
            {
                _txtApiKey.UseSystemPasswordChar = !_txtApiKey.UseSystemPasswordChar;
                _btnToggleApiKey.Text = _txtApiKey.UseSystemPasswordChar ? "Показать" : "Скрыть";
            };
            grid.Controls.Add(_btnToggleApiKey, 2, 2);

            _lblUsername = CreateFieldLabel("Логин:");
            grid.Controls.Add(_lblUsername, 3, 2);
            _txtUsername = new TextBox();
            _txtUsername.Dock = DockStyle.Fill;
            grid.Controls.Add(_txtUsername, 4, 2);

            // Put password inline inside row 3 left or column 5? Let's put Password cleanly on row 3 left when in UserPass mode,
            // and Ignore SSL checkbox on row 3 right!
            _lblPassword = CreateFieldLabel("Пароль:");
            grid.Controls.Add(_lblPassword, 0, 3);
            _txtPassword = new TextBox();
            _txtPassword.Dock = DockStyle.Fill;
            _txtPassword.UseSystemPasswordChar = true;
            grid.Controls.Add(_txtPassword, 1, 3);
            grid.SetColumnSpan(_txtPassword, 2);

            _chkIgnoreSsl = new CheckBox();
            _chkIgnoreSsl.Text = "Игнорировать ошибки SSL-сертификата (verify=False)";
            _chkIgnoreSsl.AutoSize = true;
            _chkIgnoreSsl.Margin = new Padding(3, 5, 3, 2);
            grid.Controls.Add(_chkIgnoreSsl, 3, 3);
            grid.SetColumnSpan(_chkIgnoreSsl, 3);

            grp.Controls.Add(grid);
            return grp;
        }

        private Control BuildMiddlePanel()
        {
            var split = new TableLayoutPanel();
            split.Dock = DockStyle.Fill;
            split.AutoSize = true;
            split.ColumnCount = 2;
            split.RowCount = 1;
            split.Margin = new Padding(0, 8, 0, 0);
            split.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 53f));
            split.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 47f));

            split.Controls.Add(BuildHostGroup(), 0, 0);
            split.Controls.Add(BuildPolicyGroup(), 1, 0);
            return split;
        }

        private Control BuildHostGroup()
        {
            var grp = new GroupBox();
            grp.Text = "2. Хост и группа блокировки";
            grp.Dock = DockStyle.Fill;
            grp.AutoSize = true;
            grp.Padding = new Padding(10, 6, 10, 8);
            grp.Margin = new Padding(0, 0, 6, 0);
            grp.BackColor = Color.White;

            var grid = new TableLayoutPanel();
            grid.Dock = DockStyle.Fill;
            grid.AutoSize = true;
            grid.ColumnCount = 2;
            grid.RowCount = 6;
            grid.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 125f));
            grid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));

            grid.Controls.Add(CreateFieldLabel("IP-адрес(а):"), 0, 0);
            _txtIpAddresses = new TextBox();
            _txtIpAddresses.Multiline = true;
            _txtIpAddresses.ScrollBars = ScrollBars.Vertical;
            _txtIpAddresses.Height = 68;
            _txtIpAddresses.Dock = DockStyle.Fill;
            _txtIpAddresses.Font = new Font("Consolas", 9.5f);
            grid.Controls.Add(_txtIpAddresses, 1, 0);

            var lblIpHint = new Label();
            lblIpHint.Text = "Один IP (например 47.97.10.196) или список через перенос строки / запятую";
            lblIpHint.ForeColor = Color.FromArgb(100, 110, 125);
            lblIpHint.Font = new Font("Segoe UI", 8.25f);
            lblIpHint.AutoSize = true;
            lblIpHint.Margin = new Padding(3, 0, 3, 4);
            grid.Controls.Add(lblIpHint, 1, 1);

            grid.Controls.Add(CreateFieldLabel("Группа (groups):"), 0, 2);
            _cmbGroupName = new ComboBox();
            _cmbGroupName.Dock = DockStyle.Fill;
            _cmbGroupName.DropDownStyle = ComboBoxStyle.DropDown;
            grid.Controls.Add(_cmbGroupName, 1, 2);

            grid.Controls.Add(CreateFieldLabel("Префикс имени:"), 0, 3);
            _txtHostPrefix = new TextBox();
            _txtHostPrefix.Dock = DockStyle.Fill;
            grid.Controls.Add(_txtHostPrefix, 1, 3);

            grid.Controls.Add(CreateFieldLabel("Комментарий:"), 0, 4);
            _txtComment = new TextBox();
            _txtComment.Dock = DockStyle.Fill;
            grid.Controls.Add(_txtComment, 1, 4);

            var optionsPanel = new FlowLayoutPanel();
            optionsPanel.Dock = DockStyle.Fill;
            optionsPanel.FlowDirection = FlowDirection.TopDown;
            optionsPanel.AutoSize = true;
            optionsPanel.Margin = new Padding(0, 4, 0, 0);

            _chkAddExisting = new CheckBox();
            _chkAddExisting.Text = "Если хост уже существует — добавить его в группу";
            _chkAddExisting.AutoSize = true;

            _chkIgnoreWarnings = new CheckBox();
            _chkIgnoreWarnings.Text = "Игнорировать предупреждения Check Point (ignore-warnings)";
            _chkIgnoreWarnings.AutoSize = true;

            optionsPanel.Controls.Add(_chkAddExisting);
            optionsPanel.Controls.Add(_chkIgnoreWarnings);
            grid.Controls.Add(optionsPanel, 0, 5);
            grid.SetColumnSpan(optionsPanel, 2);

            grp.Controls.Add(grid);
            return grp;
        }

        private Control BuildPolicyGroup()
        {
            var grp = new GroupBox();
            grp.Text = "3. Публикация и установка политики";
            grp.Dock = DockStyle.Fill;
            grp.AutoSize = true;
            grp.Padding = new Padding(10, 6, 10, 8);
            grp.Margin = new Padding(6, 0, 0, 0);
            grp.BackColor = Color.White;

            var grid = new TableLayoutPanel();
            grid.Dock = DockStyle.Fill;
            grid.AutoSize = true;
            grid.ColumnCount = 2;
            grid.RowCount = 5;
            grid.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 120f));
            grid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));

            _chkInstallPolicy = new CheckBox();
            _chkInstallPolicy.Text = "Установить политику после публикации (install-policy)";
            _chkInstallPolicy.AutoSize = true;
            _chkInstallPolicy.Font = new Font(Font, FontStyle.Bold);
            _chkInstallPolicy.CheckedChanged += delegate { UpdatePolicyControlsState(); };
            grid.Controls.Add(_chkInstallPolicy, 0, 0);
            grid.SetColumnSpan(_chkInstallPolicy, 2);

            grid.Controls.Add(CreateFieldLabel("Пакет политик:"), 0, 1);
            _cmbPolicyPackage = new ComboBox();
            _cmbPolicyPackage.Dock = DockStyle.Fill;
            _cmbPolicyPackage.DropDownStyle = ComboBoxStyle.DropDown;
            grid.Controls.Add(_cmbPolicyPackage, 1, 1);

            grid.Controls.Add(CreateFieldLabel("Шлюзы (targets):"), 0, 2);
            _cmbTargets = new ComboBox();
            _cmbTargets.Dock = DockStyle.Fill;
            _cmbTargets.DropDownStyle = ComboBoxStyle.DropDown;
            grid.Controls.Add(_cmbTargets, 1, 2);

            grid.Controls.Add(CreateFieldLabel("Типы политики:"), 0, 3);
            var flagsPanel = new FlowLayoutPanel();
            flagsPanel.Dock = DockStyle.Fill;
            flagsPanel.AutoSize = true;
            flagsPanel.FlowDirection = FlowDirection.LeftToRight;
            flagsPanel.WrapContents = true;

            _chkPolicyAccess = new CheckBox();
            _chkPolicyAccess.Text = "Access";
            _chkPolicyAccess.AutoSize = true;

            _chkPolicyThreat = new CheckBox();
            _chkPolicyThreat.Text = "Threat Prevention";
            _chkPolicyThreat.AutoSize = true;

            _chkPolicyQos = new CheckBox();
            _chkPolicyQos.Text = "QoS";
            _chkPolicyQos.AutoSize = true;

            flagsPanel.Controls.Add(_chkPolicyAccess);
            flagsPanel.Controls.Add(_chkPolicyThreat);
            flagsPanel.Controls.Add(_chkPolicyQos);
            grid.Controls.Add(flagsPanel, 1, 3);

            _lblWorkflowHint = new Label();
            _lblWorkflowHint.Dock = DockStyle.Fill;
            _lblWorkflowHint.AutoSize = true;
            _lblWorkflowHint.ForeColor = Color.FromArgb(70, 85, 105);
            _lblWorkflowHint.Font = new Font("Segoe UI", 8.5f);
            _lblWorkflowHint.Margin = new Padding(3, 12, 3, 4);
            grid.Controls.Add(_lblWorkflowHint, 0, 4);
            grid.SetColumnSpan(_lblWorkflowHint, 2);

            grp.Controls.Add(grid);
            return grp;
        }

        private Control BuildActionsPanel()
        {
            var panel = new TableLayoutPanel();
            panel.Dock = DockStyle.Fill;
            panel.AutoSize = true;
            panel.ColumnCount = 3;
            panel.RowCount = 1;
            panel.Margin = new Padding(0, 10, 0, 4);
            panel.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
            panel.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 120f));
            panel.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 165f));

            _btnExecute = new Button();
            _btnExecute.Text = "Добавить в группу, опубликовать и установить политику";
            _btnExecute.Dock = DockStyle.Fill;
            _btnExecute.Height = 38;
            _btnExecute.BackColor = Color.FromArgb(0, 103, 192);
            _btnExecute.ForeColor = Color.White;
            _btnExecute.FlatStyle = FlatStyle.Flat;
            _btnExecute.FlatAppearance.BorderSize = 0;
            _btnExecute.Font = new Font("Segoe UI", 10f, FontStyle.Bold);
            _btnExecute.Cursor = Cursors.Hand;
            _btnExecute.Click += OnExecuteClick;
            panel.Controls.Add(_btnExecute, 0, 0);

            _btnCancel = new Button();
            _btnCancel.Text = "Отмена";
            _btnCancel.Dock = DockStyle.Fill;
            _btnCancel.Height = 38;
            _btnCancel.Enabled = false;
            _btnCancel.Margin = new Padding(8, 3, 3, 3);
            _btnCancel.Click += OnCancelClick;
            panel.Controls.Add(_btnCancel, 1, 0);

            _btnSaveConfig = new Button();
            _btnSaveConfig.Text = "Сохранить настройки";
            _btnSaveConfig.Dock = DockStyle.Fill;
            _btnSaveConfig.Height = 38;
            _btnSaveConfig.Margin = new Padding(6, 3, 0, 3);
            _btnSaveConfig.Click += OnSaveConfigClick;
            panel.Controls.Add(_btnSaveConfig, 2, 0);

            return panel;
        }

        private Control BuildProgressPanel()
        {
            var panel = new TableLayoutPanel();
            panel.Dock = DockStyle.Fill;
            panel.AutoSize = true;
            panel.ColumnCount = 2;
            panel.RowCount = 1;
            panel.Margin = new Padding(0, 2, 0, 6);
            panel.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 65f));
            panel.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 35f));

            _progressBar = new ProgressBar();
            _progressBar.Dock = DockStyle.Fill;
            _progressBar.Height = 18;
            _progressBar.Minimum = 0;
            _progressBar.Maximum = 100;
            _progressBar.Style = ProgressBarStyle.Continuous;
            panel.Controls.Add(_progressBar, 0, 0);

            _lblStatus = new Label();
            _lblStatus.Text = "Готово";
            _lblStatus.Dock = DockStyle.Fill;
            _lblStatus.TextAlign = ContentAlignment.MiddleRight;
            _lblStatus.ForeColor = Color.FromArgb(60, 70, 85);
            panel.Controls.Add(_lblStatus, 1, 0);

            return panel;
        }

        private Control BuildLogGroup()
        {
            var grp = new GroupBox();
            grp.Text = "Журнал выполнения";
            grp.Dock = DockStyle.Fill;
            grp.Padding = new Padding(8, 4, 8, 8);
            grp.BackColor = Color.White;

            var grid = new TableLayoutPanel();
            grid.Dock = DockStyle.Fill;
            grid.ColumnCount = 1;
            grid.RowCount = 2;
            grid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
            grid.RowStyles.Add(new RowStyle(SizeType.Percent, 100f));
            grid.RowStyles.Add(new RowStyle(SizeType.AutoSize));

            _rtbLog = new RichTextBox();
            _rtbLog.Dock = DockStyle.Fill;
            _rtbLog.ReadOnly = true;
            _rtbLog.BackColor = Color.FromArgb(24, 28, 34);
            _rtbLog.ForeColor = Color.FromArgb(225, 232, 240);
            _rtbLog.Font = new Font("Consolas", 9.25f);
            _rtbLog.BorderStyle = BorderStyle.FixedSingle;
            _rtbLog.WordWrap = true;
            grid.Controls.Add(_rtbLog, 0, 0);

            var logButtons = new FlowLayoutPanel();
            logButtons.Dock = DockStyle.Fill;
            logButtons.FlowDirection = FlowDirection.RightToLeft;
            logButtons.AutoSize = true;
            logButtons.Margin = new Padding(0, 4, 0, 0);

            _btnClearLog = new Button();
            _btnClearLog.Text = "Очистить лог";
            _btnClearLog.AutoSize = true;
            _btnClearLog.Click += delegate { _rtbLog.Clear(); };

            _btnCopyLog = new Button();
            _btnCopyLog.Text = "Копировать лог";
            _btnCopyLog.AutoSize = true;
            _btnCopyLog.Click += delegate
            {
                if (!string.IsNullOrEmpty(_rtbLog.Text))
                {
                    Clipboard.SetText(_rtbLog.Text);
                    _lblStatus.Text = "Лог скопирован в буфер обмена";
                }
            };

            logButtons.Controls.Add(_btnClearLog);
            logButtons.Controls.Add(_btnCopyLog);
            grid.Controls.Add(logButtons, 0, 1);

            grp.Controls.Add(grid);
            return grp;
        }

        private static Label CreateFieldLabel(string text)
        {
            var lbl = new Label();
            lbl.Text = text;
            lbl.TextAlign = ContentAlignment.MiddleLeft;
            lbl.Dock = DockStyle.Fill;
            lbl.Margin = new Padding(0, 3, 4, 3);
            return lbl;
        }

        private void UpdateAuthModeControls()
        {
            bool useApiKey = _rbApiKey.Checked;
            _lblApiKey.Enabled = useApiKey;
            _txtApiKey.Enabled = useApiKey;
            _btnToggleApiKey.Enabled = useApiKey;

            _lblUsername.Enabled = !useApiKey;
            _txtUsername.Enabled = !useApiKey;
            _lblPassword.Enabled = !useApiKey;
            _txtPassword.Enabled = !useApiKey;
        }

        private void UpdatePolicyControlsState()
        {
            bool install = _chkInstallPolicy.Checked;
            _cmbPolicyPackage.Enabled = install && !_isBusy;
            _cmbTargets.Enabled = install && !_isBusy;
            _chkPolicyAccess.Enabled = install && !_isBusy;
            _chkPolicyThreat.Enabled = install && !_isBusy;
            _chkPolicyQos.Enabled = install && !_isBusy;

            if (install)
            {
                _btnExecute.Text = "Добавить в группу, опубликовать и установить политику";
                _lblWorkflowHint.Text =
                    "Сценарий: login → add-host (или set-host) → publish → ожидание show-task → install-policy → ожидание show-task → logout";
            }
            else
            {
                _btnExecute.Text = "Добавить в группу и опубликовать изменения";
                _lblWorkflowHint.Text =
                    "Сценарий: login → add-host (или set-host) → publish → ожидание show-task → logout";
            }
        }

        private void LoadConfigToUi(AppConfig cfg)
        {
            _txtServerUrl.Text = cfg.ServerUrl;
            _txtDomain.Text = cfg.Domain;
            _rbApiKey.Checked = cfg.AuthMode == AuthMode.ApiKey;
            _rbUserPass.Checked = cfg.AuthMode == AuthMode.UsernamePassword;
            _txtApiKey.Text = cfg.ApiKey;
            _txtUsername.Text = cfg.Username;
            _txtPassword.Text = cfg.Password;
            _chkIgnoreSsl.Checked = cfg.IgnoreSslErrors;

            _cmbGroupName.Text = cfg.GroupName;
            _txtHostPrefix.Text = cfg.HostNamePrefix;
            _txtComment.Text = cfg.HostComment;
            _chkAddExisting.Checked = cfg.AddExistingHostToGroup;
            _chkIgnoreWarnings.Checked = cfg.IgnoreWarnings;

            _chkInstallPolicy.Checked = cfg.InstallPolicy;
            _cmbPolicyPackage.Text = cfg.PolicyPackage;
            _cmbTargets.Text = cfg.Targets;
            _chkPolicyAccess.Checked = cfg.PolicyAccess;
            _chkPolicyThreat.Checked = cfg.PolicyThreatPrevention;
            _chkPolicyQos.Checked = cfg.PolicyQos;
        }

        private AppConfig ReadConfigFromUi()
        {
            var cfg = new AppConfig();
            cfg.ServerUrl = _txtServerUrl.Text.Trim();
            cfg.Domain = _txtDomain.Text.Trim();
            cfg.AuthMode = _rbApiKey.Checked ? AuthMode.ApiKey : AuthMode.UsernamePassword;
            cfg.ApiKey = _txtApiKey.Text.Trim();
            cfg.Username = _txtUsername.Text.Trim();
            cfg.Password = _txtPassword.Text;
            cfg.IgnoreSslErrors = _chkIgnoreSsl.Checked;

            cfg.GroupName = _cmbGroupName.Text.Trim();
            cfg.HostNamePrefix = _txtHostPrefix.Text;
            cfg.HostComment = _txtComment.Text.Trim();
            cfg.AddExistingHostToGroup = _chkAddExisting.Checked;
            cfg.IgnoreWarnings = _chkIgnoreWarnings.Checked;

            cfg.InstallPolicy = _chkInstallPolicy.Checked;
            cfg.PolicyPackage = _cmbPolicyPackage.Text.Trim();
            cfg.Targets = _cmbTargets.Text.Trim();
            cfg.PolicyAccess = _chkPolicyAccess.Checked;
            cfg.PolicyThreatPrevention = _chkPolicyThreat.Checked;
            cfg.PolicyQos = _chkPolicyQos.Checked;
            return cfg;
        }

        private void SetBusy(bool busy, string statusText)
        {
            _isBusy = busy;
            _btnExecute.Enabled = !busy;
            _btnTestConnection.Enabled = !busy;
            _btnLoadObjects.Enabled = !busy;
            _btnSaveConfig.Enabled = !busy;
            _btnCancel.Enabled = busy;

            _txtServerUrl.Enabled = !busy;
            _txtDomain.Enabled = !busy;
            _rbApiKey.Enabled = !busy;
            _rbUserPass.Enabled = !busy;
            _chkIgnoreSsl.Enabled = !busy;
            _txtIpAddresses.Enabled = !busy;
            _cmbGroupName.Enabled = !busy;
            _txtHostPrefix.Enabled = !busy;
            _txtComment.Enabled = !busy;
            _chkAddExisting.Enabled = !busy;
            _chkIgnoreWarnings.Enabled = !busy;
            _chkInstallPolicy.Enabled = !busy;

            if (busy)
            {
                _txtApiKey.Enabled = false;
                _btnToggleApiKey.Enabled = false;
                _txtUsername.Enabled = false;
                _txtPassword.Enabled = false;
            }
            else
            {
                UpdateAuthModeControls();
            }

            UpdatePolicyControlsState();

            if (!string.IsNullOrEmpty(statusText))
            {
                _lblStatus.Text = statusText;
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
                    int val = Math.Max(0, Math.Min(100, p.Percent.Value));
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

        private async void OnTestConnectionClick(object sender, EventArgs e)
        {
            if (_isBusy)
            {
                return;
            }

            AppConfig cfg = ReadConfigFromUi();
            SaveConfigQuietly(cfg);

            _cts = new CancellationTokenSource();
            _progressBar.Value = 0;
            SetBusy(true, "Проверка подключения...");
            try
            {
                await _workflowService.TestConnectionAsync(cfg, CreateProgressReporter(), _cts.Token);
            }
            catch (OperationCanceledException)
            {
                AppendLog("Проверка подключения отменена пользователем.", LogLevel.Warning);
                _lblStatus.Text = "Отменено";
            }
            catch (Exception ex)
            {
                AppendLog("Ошибка подключения: " + ex.Message, LogLevel.Error);
                _lblStatus.Text = "Ошибка подключения";
            }
            finally
            {
                DisposeCts();
                SetBusy(false, null);
            }
        }

        private async void OnLoadObjectsClick(object sender, EventArgs e)
        {
            if (_isBusy)
            {
                return;
            }

            AppConfig cfg = ReadConfigFromUi();
            SaveConfigQuietly(cfg);

            _cts = new CancellationTokenSource();
            _progressBar.Value = 0;
            SetBusy(true, "Загрузка объектов с сервера...");
            try
            {
                ServerObjectsResult objects = await _workflowService.LoadServerObjectsAsync(cfg, CreateProgressReporter(), _cts.Token);
                PopulateCombo(_cmbGroupName, objects.Groups);
                PopulateCombo(_cmbPolicyPackage, objects.Packages);
                PopulateCombo(_cmbTargets, objects.Gateways);
            }
            catch (OperationCanceledException)
            {
                AppendLog("Загрузка объектов отменена.", LogLevel.Warning);
                _lblStatus.Text = "Отменено";
            }
            catch (Exception ex)
            {
                AppendLog("Ошибка загрузки объектов: " + ex.Message, LogLevel.Error);
                _lblStatus.Text = "Ошибка загрузки";
            }
            finally
            {
                DisposeCts();
                SetBusy(false, null);
            }
        }

        private static void PopulateCombo(ComboBox combo, List<string> items)
        {
            string currentText = combo.Text;
            combo.BeginUpdate();
            try
            {
                combo.Items.Clear();
                if (items != null)
                {
                    for (int i = 0; i < items.Count; i++)
                    {
                        combo.Items.Add(items[i]);
                    }
                }
            }
            finally
            {
                combo.EndUpdate();
            }
            combo.Text = currentText;
        }

        private async void OnExecuteClick(object sender, EventArgs e)
        {
            if (_isBusy)
            {
                return;
            }

            AppConfig cfg = ReadConfigFromUi();
            IpParseResult ipParse = IpInputParser.Parse(_txtIpAddresses.Text);

            if (ipParse.InvalidTokens.Count > 0)
            {
                string invalidMsg = "Обнаружены некорректные IP-адреса: " + string.Join(", ", ipParse.InvalidTokens.ToArray());
                AppendLog(invalidMsg, LogLevel.Error);
                MessageBox.Show(this, invalidMsg, "Ошибка валидации IP", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            var request = new BlockWorkflowRequest
            {
                Config = cfg,
                IpAddresses = ipParse.ValidIps
            };

            List<string> validationErrors = BlockWorkflowService.ValidateRequest(request);
            if (validationErrors.Count > 0)
            {
                string msg = string.Join(Environment.NewLine, validationErrors.ToArray());
                AppendLog("Ошибка валидации: " + msg.Replace(Environment.NewLine, " "), LogLevel.Error);
                MessageBox.Show(this, msg, "Проверьте параметры", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            SaveConfigQuietly(cfg);

            _cts = new CancellationTokenSource();
            _progressBar.Value = 0;
            SetBusy(true, "Выполнение...");
            AppendLog("------------------------------------------------------------", LogLevel.Info);

            try
            {
                BlockWorkflowResult result = await _workflowService.ExecuteAsync(
                    request,
                    CreateProgressReporter(),
                    _cts.Token);

                _progressBar.Value = 100;
                _lblStatus.Text = "Выполнено успешно";
                AppendLog(result.Summary, result.PartiallySucceeded ? LogLevel.Warning : LogLevel.Success);
            }
            catch (OperationCanceledException)
            {
                AppendLog("Операция отменена пользователем.", LogLevel.Warning);
                _lblStatus.Text = "Отменено";
            }
            catch (CheckpointApiException apiEx)
            {
                AppendLog(
                    string.Format("Ошибка Check Point API [{0}] (HTTP {1}, code={2}): {3}",
                        apiEx.Command, apiEx.StatusCode, apiEx.ErrorCode, apiEx.Message),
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
                DisposeCts();
                SetBusy(false, null);
            }
        }

        private void OnCancelClick(object sender, EventArgs e)
        {
            if (_cts != null && !_cts.IsCancellationRequested)
            {
                AppendLog("Запрошена отмена операции...", LogLevel.Warning);
                _cts.Cancel();
            }
        }

        private void OnSaveConfigClick(object sender, EventArgs e)
        {
            try
            {
                AppConfig cfg = ReadConfigFromUi();
                _configStorage.Save(cfg);
                AppendLog("Настройки сохранены (API-ключ и пароль зашифрованы через Windows DPAPI).", LogLevel.Success);
                _lblStatus.Text = "Настройки сохранены";
            }
            catch (Exception ex)
            {
                AppendLog("Не удалось сохранить настройки: " + ex.Message, LogLevel.Error);
            }
        }

        private void SaveConfigQuietly(AppConfig cfg)
        {
            try
            {
                _configStorage.Save(cfg);
            }
            catch
            {
                // Ignore background save errors
            }
        }

        private void OnFormClosing(object sender, FormClosingEventArgs e)
        {
            if (_isBusy && _cts != null)
            {
                _cts.Cancel();
            }
            SaveConfigQuietly(ReadConfigFromUi());
        }

        private void DisposeCts()
        {
            if (_cts != null)
            {
                _cts.Dispose();
                _cts = null;
            }
        }
    }
}
