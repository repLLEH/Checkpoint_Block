using System;
using System.Collections.Generic;
using System.Runtime.ExceptionServices;
using System.Threading;
using System.Threading.Tasks;
using CheckpointBlocker.Models;

namespace CheckpointBlocker.Services
{
    public class BlockWorkflowService
    {
        public static List<string> ValidateRequest(BlockWorkflowRequest request)
        {
            var errors = new List<string>();
            if (request == null || request.Config == null)
            {
                errors.Add("Отсутствуют параметры запроса.");
                return errors;
            }

            AppConfig cfg = request.Config;
            try
            {
                CheckpointApiClient.NormalizeBaseUrl(cfg.ServerUrl);
            }
            catch (Exception ex)
            {
                errors.Add(ex.Message);
            }

            if (cfg.AuthMode == AuthMode.ApiKey)
            {
                if (string.IsNullOrWhiteSpace(cfg.ApiKey))
                {
                    errors.Add("API-ключ не задан.");
                }
            }
            else
            {
                if (string.IsNullOrWhiteSpace(cfg.Username) || string.IsNullOrEmpty(cfg.Password))
                {
                    errors.Add("Укажите логин и пароль для подключения к Check Point.");
                }
            }

            if (request.IpAddresses == null || request.IpAddresses.Count == 0)
            {
                errors.Add("Укажите хотя бы один корректный IP-адрес.");
            }
            else
            {
                for (int i = 0; i < request.IpAddresses.Count; i++)
                {
                    if (IpInputParser.ContainsForbiddenAddress(request.IpAddresses[i]))
                    {
                        errors.Add("Адрес " + request.IpAddresses[i] + " запрещён для ввода.");
                        break;
                    }
                }
            }

            if (string.IsNullOrWhiteSpace(cfg.GroupName))
            {
                errors.Add("Укажите имя группы Check Point (например, Block Group).");
            }

            if (cfg.InstallPolicy)
            {
                if (string.IsNullOrWhiteSpace(cfg.PolicyPackage))
                {
                    errors.Add("Укажите пакет политик (policy-package) для установки политики.");
                }
                if (cfg.GetParsedTargets().Count == 0)
                {
                    errors.Add("Укажите хотя бы один целевой шлюз (targets) для установки политики.");
                }
                if (!cfg.PolicyAccess && !cfg.PolicyThreatPrevention && !cfg.PolicyQos)
                {
                    errors.Add("Выберите хотя бы один тип политики (Access, Threat Prevention или QoS).");
                }
            }

            return errors;
        }

        public async Task<LoginResult> TestConnectionAsync(
            AppConfig config,
            IProgress<WorkflowProgress> progress,
            CancellationToken ct)
        {
            using (var client = new CheckpointApiClient(config.ServerUrl, config.IgnoreSslErrors, config.RequestTimeoutSeconds))
            {
                Report(progress, string.Format("Подключение к {0}...", client.BaseApiUrl), LogLevel.Info, 20, "Проверка подключения");
                LoginResult login = await client.LoginAsync(config, ct).ConfigureAwait(false);
                ExceptionDispatchInfo capturedError = null;

                try
                {
                    Report(
                        progress,
                        string.Format("Авторизация успешна! Версия API: {0}, таймаут сессии: {1} сек.",
                            string.IsNullOrEmpty(login.ApiServerVersion) ? "не указана" : login.ApiServerVersion,
                            login.SessionTimeout),
                        LogLevel.Success,
                        70,
                        "Успешно");
                }
                catch (Exception ex)
                {
                    capturedError = ExceptionDispatchInfo.Capture(ex);
                }

                await SafeLogoutAsync(client, progress).ConfigureAwait(false);

                if (capturedError != null)
                {
                    capturedError.Throw();
                }

                Report(progress, "Проверка подключения завершена.", LogLevel.Info, 100, "Готово");
                return login;
            }
        }

        public async Task<ServerObjectsResult> LoadServerObjectsAsync(
            AppConfig config,
            IProgress<WorkflowProgress> progress,
            CancellationToken ct)
        {
            var result = new ServerObjectsResult();
            using (var client = new CheckpointApiClient(config.ServerUrl, config.IgnoreSslErrors, config.RequestTimeoutSeconds))
            {
                Report(progress, string.Format("Подключение к {0} для загрузки справочников...", client.BaseApiUrl), LogLevel.Info, 10, "Загрузка объектов");
                await client.LoginAsync(config, ct).ConfigureAwait(false);
                ExceptionDispatchInfo capturedError = null;

                try
                {
                    Report(progress, "Загрузка списка групп (show-groups)...", LogLevel.Info, 30, "Загрузка групп");
                    result.Groups = await client.ShowGroupsAsync(ct).ConfigureAwait(false);
                    Report(progress, string.Format("Загружено групп: {0}.", result.Groups.Count), LogLevel.Info, 50, "Загрузка пакетов");

                    Report(progress, "Загрузка пакетов политик (show-packages)...", LogLevel.Info, 55, "Загрузка пакетов");
                    result.Packages = await client.ShowPackagesAsync(ct).ConfigureAwait(false);
                    Report(progress, string.Format("Загружено пакетов политик: {0}.", result.Packages.Count), LogLevel.Info, 75, "Загрузка шлюзов");

                    Report(progress, "Загрузка шлюзов и серверов (show-gateways-and-servers)...", LogLevel.Info, 80, "Загрузка шлюзов");
                    result.Gateways = await client.ShowGatewaysAndServersAsync(ct).ConfigureAwait(false);
                    Report(progress, string.Format("Загружено шлюзов/серверов: {0}.", result.Gateways.Count), LogLevel.Success, 95, "Завершение");
                }
                catch (Exception ex)
                {
                    capturedError = ExceptionDispatchInfo.Capture(ex);
                }

                await SafeLogoutAsync(client, progress).ConfigureAwait(false);

                if (capturedError != null)
                {
                    capturedError.Throw();
                }

                Report(progress, "Справочники успешно обновлены.", LogLevel.Success, 100, "Готово");
                return result;
            }
        }

        public async Task<BlockWorkflowResult> ExecuteAsync(
            BlockWorkflowRequest request,
            IProgress<WorkflowProgress> progress,
            CancellationToken ct)
        {
            List<string> validationErrors = ValidateRequest(request);
            if (validationErrors.Count > 0)
            {
                throw new ArgumentException(string.Join(Environment.NewLine, validationErrors.ToArray()));
            }

            AppConfig cfg = request.Config;
            var result = new BlockWorkflowResult();
            bool hasUnpublishedChanges = false;

            using (var client = new CheckpointApiClient(cfg.ServerUrl, cfg.IgnoreSslErrors, cfg.RequestTimeoutSeconds))
            {
                Report(progress, string.Format("Шаг 1: Авторизация на {0}...", client.BaseApiUrl), LogLevel.Info, 5, "Авторизация");
                LoginResult login = await client.LoginAsync(cfg, ct).ConfigureAwait(false);
                Report(
                    progress,
                    string.Format("Сессия Check Point открыта (API v{0}, sid получен).",
                        string.IsNullOrEmpty(login.ApiServerVersion) ? "?" : login.ApiServerVersion),
                    LogLevel.Success,
                    12,
                    "Авторизация успешна");

                ExceptionDispatchInfo capturedError = null;

                try
                {
                    string groupName = cfg.GroupName.Trim();
                    string prefix = cfg.HostNamePrefix ?? string.Empty;
                    int totalIps = request.IpAddresses.Count;
                    bool removing = request.Action == WorkflowAction.RemoveFromGroup;

                    Report(
                        progress,
                        removing
                            ? string.Format("Шаг 2: Удаление адресов ({0} шт.) из группы '{1}'...", totalIps, groupName)
                            : string.Format("Шаг 2: Добавление адресов ({0} шт.) в группу '{1}'...", totalIps, groupName),
                        LogLevel.Info,
                        15,
                        removing ? "Удаление из группы" : "Добавление хостов");

                    for (int i = 0; i < totalIps; i++)
                    {
                        ct.ThrowIfCancellationRequested();
                        string ip = request.IpAddresses[i];
                        string hostName = prefix + ip;
                        int stepPercent = 15 + (int)Math.Round(((i + 1.0) / totalIps) * 25.0);

                        HostMembership membership = await client.GetHostMembershipAsync(ip, groupName, ct).ConfigureAwait(false);

                        if (removing)
                        {
                            if (!membership.IsInGroup)
                            {
                                Report(
                                    progress,
                                    string.Format("Адрес {0} не состоит в группе '{1}'.", ip, groupName),
                                    LogLevel.Warning,
                                    stepPercent,
                                    "Адреса нет в группе");
                                continue;
                            }

                            string member = membership.MemberName;
                            if (string.IsNullOrEmpty(member))
                            {
                                member = string.IsNullOrEmpty(membership.Name) ? membership.Uid : membership.Name;
                            }
                            if (string.IsNullOrEmpty(member))
                            {
                                member = hostName;
                            }
                            await client.RemoveMemberFromGroupAsync(groupName, member, cfg.IgnoreWarnings, ct).ConfigureAwait(false);
                            hasUnpublishedChanges = true;
                            result.HostsRemoved++;
                            Report(
                                progress,
                                string.Format("Адрес {0} удалён из группы '{1}'.", ip, groupName),
                                LogLevel.Success,
                                stepPercent,
                                string.Format("Удалено {0}/{1}", i + 1, totalIps));
                            continue;
                        }

                        if (membership.IsInGroup)
                        {
                            Report(
                                progress,
                                string.Format("Адрес {0} уже есть в группе '{1}'. Добавление, публикация и установка политики пропущены. Сессия будет закрыта.", ip, groupName),
                                LogLevel.Warning,
                                stepPercent,
                                "Адрес уже в группе");
                            continue;
                        }

                        if (membership.HostExists)
                        {
                            if (!string.IsNullOrEmpty(membership.Uid))
                            {
                                await client.AddMemberToGroupAsync(groupName, membership.Uid, cfg.IgnoreWarnings, ct).ConfigureAwait(false);
                            }
                            else
                            {
                                await client.SetHostAddGroupAsync(hostName, false, groupName, cfg.IgnoreWarnings, ct).ConfigureAwait(false);
                            }

                            hasUnpublishedChanges = true;
                            result.HostsUpdated++;
                            Report(
                                progress,
                                string.Format("Существующий хост для IP {0} добавлен в группу '{1}'.", ip, groupName),
                                LogLevel.Success,
                                stepPercent,
                                string.Format("Обработано {0}/{1}", i + 1, totalIps));
                            continue;
                        }

                        CheckpointApiException duplicateError = null;
                        bool addedNew = false;

                        try
                        {
                            await client.AddHostAsync(
                                hostName,
                                ip,
                                groupName,
                                cfg.HostComment,
                                cfg.IgnoreWarnings,
                                ct).ConfigureAwait(false);
                            addedNew = true;
                        }
                        catch (CheckpointApiException ex)
                        {
                            if (cfg.AddExistingHostToGroup && ex.IsDuplicateObjectError())
                            {
                                duplicateError = ex;
                            }
                            else
                            {
                                throw;
                            }
                        }

                        if (addedNew)
                        {
                            hasUnpublishedChanges = true;
                            result.HostsCreated++;
                            Report(
                                progress,
                                string.Format("Создан хост '{0}' ({1}) и добавлен в группу '{2}'.", hostName, ip, groupName),
                                LogLevel.Success,
                                stepPercent,
                                string.Format("Добавлено {0}/{1}", i + 1, totalIps));
                        }
                        else if (duplicateError != null)
                        {
                            Report(
                                progress,
                                string.Format("Хост '{0}' ({1}) уже существует. Добавляем существующий объект в группу '{2}'...", hostName, ip, groupName),
                                LogLevel.Warning,
                                stepPercent,
                                "Обновление существующего хоста");

                            bool updated = await AttachExistingHostToGroupAsync(
                                client,
                                hostName,
                                ip,
                                groupName,
                                cfg.IgnoreWarnings,
                                ct).ConfigureAwait(false);

                            if (!updated)
                            {
                                ExceptionDispatchInfo.Capture(duplicateError).Throw();
                            }

                            hasUnpublishedChanges = true;
                            result.HostsUpdated++;
                            Report(
                                progress,
                                string.Format("Существующий хост для IP {0} добавлен в группу '{1}'.", ip, groupName),
                                LogLevel.Success,
                                stepPercent,
                                string.Format("Обработано {0}/{1}", i + 1, totalIps));
                        }
                    }

                    if (!hasUnpublishedChanges)
                    {
                        result.Success = true;
                        result.NoChanges = true;
                        result.Summary = removing
                            ? string.Format("Адреса нет в группе «{0}». Публикация и установка политики не выполнялись.", groupName)
                            : string.Format("Адрес уже есть в группе «{0}». Публикация и установка политики не выполнялись.", groupName);
                        Report(progress, result.Summary, LogLevel.Warning, 100, "Без изменений");
                    }
                    else
                    {
                    ct.ThrowIfCancellationRequested();
                    Report(progress, "Шаг 3: Публикация изменений (publish)...", LogLevel.Info, 45, "Публикация");
                    string publishTaskId = await client.PublishAsync(ct).ConfigureAwait(false);
                    result.PublishTaskId = publishTaskId;

                    if (!string.IsNullOrEmpty(publishTaskId))
                    {
                        Report(
                            progress,
                            string.Format("Задача публикации создана (task-id: {0}). Ожидание завершения...", publishTaskId),
                            LogLevel.Info,
                            50,
                            "Ожидание публикации");

                        int lastLoggedPct = -1;
                        TaskStatusResult publishStatus = await client.WaitForTaskAsync(
                            publishTaskId,
                            cfg.TaskPollIntervalMs,
                            cfg.PublishTimeoutSeconds,
                            delegate(TaskStatusResult st)
                            {
                                if (st.ProgressPercentage != lastLoggedPct)
                                {
                                    lastLoggedPct = st.ProgressPercentage;
                                    int mapped = 50 + (int)Math.Round(st.ProgressPercentage * (cfg.InstallPolicy ? 0.20 : 0.45));
                                    Report(
                                        progress,
                                        string.Format("Публикация: {0} ({1}%)", st.Status, st.ProgressPercentage),
                                        LogLevel.Info,
                                        mapped,
                                        string.Format("Публикация {0}%", st.ProgressPercentage));
                                }
                            },
                            ct).ConfigureAwait(false);

                        if (!publishStatus.IsSucceeded())
                        {
                            string details = FormatTaskDetails(publishStatus);
                            throw new InvalidOperationException(
                                string.Format("Публикация завершилась со статусом '{0}'. {1}", publishStatus.Status, details));
                        }
                    }

                    hasUnpublishedChanges = false;
                    Report(
                        progress,
                        "Изменения успешно опубликованы.",
                        LogLevel.Success,
                        cfg.InstallPolicy ? 70 : 95,
                        "Публикация завершена");

                    // Step 4: Install Policy (optional)
                    if (cfg.InstallPolicy)
                    {
                        ct.ThrowIfCancellationRequested();
                        List<string> targets = cfg.GetParsedTargets();
                        string policyPkg = cfg.PolicyPackage.Trim();

                        Report(
                            progress,
                            string.Format("Шаг 4: Установка политики '{0}' на [{1}] (Access={2}, ThreatPrevention={3}, QoS={4})...",
                                policyPkg,
                                string.Join(", ", targets.ToArray()),
                                cfg.PolicyAccess,
                                cfg.PolicyThreatPrevention,
                                cfg.PolicyQos),
                            LogLevel.Info,
                            72,
                            "Установка политики");

                        string installTaskId = await client.InstallPolicyAsync(
                            policyPkg,
                            targets,
                            cfg.PolicyAccess,
                            cfg.PolicyThreatPrevention,
                            cfg.PolicyQos,
                            ct).ConfigureAwait(false);

                        result.InstallPolicyTaskId = installTaskId;

                        if (!string.IsNullOrEmpty(installTaskId))
                        {
                            Report(
                                progress,
                                string.Format("Задача установки политики создана (task-id: {0}). Ожидание завершения...", installTaskId),
                                LogLevel.Info,
                                75,
                                "Установка политики");

                            int lastInstallPct = -1;
                            TaskStatusResult installStatus = await client.WaitForTaskAsync(
                                installTaskId,
                                cfg.TaskPollIntervalMs,
                                cfg.InstallPolicyTimeoutSeconds,
                                delegate(TaskStatusResult st)
                                {
                                    if (st.ProgressPercentage != lastInstallPct)
                                    {
                                        lastInstallPct = st.ProgressPercentage;
                                        int mapped = 75 + (int)Math.Round(st.ProgressPercentage * 0.22);
                                        Report(
                                            progress,
                                            string.Format("Установка политики: {0} ({1}%)", st.Status, st.ProgressPercentage),
                                            LogLevel.Info,
                                            mapped,
                                            string.Format("Политика {0}%", st.ProgressPercentage));
                                    }
                                },
                                ct).ConfigureAwait(false);

                            if (installStatus.IsSucceeded())
                            {
                                Report(progress, "Политика успешно установлена на все целевые шлюзы.", LogLevel.Success, 97, "Политика установлена");
                            }
                            else if (installStatus.IsPartiallySucceeded())
                            {
                                result.PartiallySucceeded = true;
                                Report(
                                    progress,
                                    "Политика установлена ЧАСТИЧНО: " + FormatTaskDetails(installStatus),
                                    LogLevel.Warning,
                                    97,
                                    "Установлено частично");
                            }
                            else
                            {
                                string details = FormatTaskDetails(installStatus);
                                throw new InvalidOperationException(
                                    string.Format("Установка политики завершилась со статусом '{0}'. {1}", installStatus.Status, details));
                            }
                        }
                    }

                    result.Success = true;
                    string policyNote = cfg.InstallPolicy
                        ? (result.PartiallySucceeded ? " Политика установлена частично." : " Политика установлена.")
                        : " Изменения опубликованы.";
                    if (request.Action == WorkflowAction.RemoveFromGroup)
                    {
                        result.Summary = string.Format(
                            "Готово! Удалено из группы: {0}.{1}",
                            result.HostsRemoved,
                            policyNote);
                    }
                    else
                    {
                        result.Summary = string.Format(
                            "Готово! Создано хостов: {0}, обновлено существующих: {1}.{2}",
                            result.HostsCreated,
                            result.HostsUpdated,
                            policyNote);
                    }
                    }
                }
                catch (Exception ex)
                {
                    capturedError = ExceptionDispatchInfo.Capture(ex);
                }

                if (capturedError != null && hasUnpublishedChanges)
                {
                    await SafeDiscardAsync(client, progress).ConfigureAwait(false);
                }

                await SafeLogoutAsync(client, progress).ConfigureAwait(false);

                if (capturedError != null)
                {
                    capturedError.Throw();
                }

                return result;
            }
        }

        private static async Task RemoveAddressFromGroupAsync(
            CheckpointApiClient client,
            string hostName,
            string ipAddress,
            string groupName,
            bool ignoreWarnings,
            CancellationToken ct)
        {
            CheckpointApiException removeByNameError = null;
            try
            {
                await client.RemoveMemberFromGroupAsync(groupName, hostName, ignoreWarnings, ct).ConfigureAwait(false);
                return;
            }
            catch (CheckpointApiException ex)
            {
                removeByNameError = ex;
            }

            string existingUid = await client.FindHostUidByIpAsync(ipAddress, ct).ConfigureAwait(false);
            if (!string.IsNullOrEmpty(existingUid))
            {
                await client.RemoveMemberFromGroupAsync(groupName, existingUid, ignoreWarnings, ct).ConfigureAwait(false);
                return;
            }

            ExceptionDispatchInfo.Capture(removeByNameError).Throw();
        }

        private static async Task<bool> AttachExistingHostToGroupAsync(
            CheckpointApiClient client,
            string hostName,
            string ipAddress,
            string groupName,
            bool ignoreWarnings,
            CancellationToken ct)
        {
            bool setHostSucceeded = false;
            try
            {
                await client.SetHostAddGroupAsync(hostName, false, groupName, ignoreWarnings, ct).ConfigureAwait(false);
                setHostSucceeded = true;
            }
            catch (CheckpointApiException)
            {
                setHostSucceeded = false;
            }

            if (setHostSucceeded)
            {
                return true;
            }

            // Host may exist under another object name with the same IP address.
            string existingUid = await client.FindHostUidByIpAsync(ipAddress, ct).ConfigureAwait(false);
            if (!string.IsNullOrEmpty(existingUid))
            {
                await client.AddMemberToGroupAsync(groupName, existingUid, ignoreWarnings, ct).ConfigureAwait(false);
                return true;
            }

            return false;
        }

        private static async Task SafeDiscardAsync(CheckpointApiClient client, IProgress<WorkflowProgress> progress)
        {
            try
            {
                Report(progress, "Откат неопубликованных изменений (discard)...", LogLevel.Warning, null, "Откат изменений");
                using (var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15)))
                {
                    await client.DiscardAsync(cts.Token).ConfigureAwait(false);
                }
                Report(progress, "Неопубликованные изменения отменены (discard OK).", LogLevel.Info, null, "Откат завершён");
            }
            catch (Exception ex)
            {
                Report(progress, "Не удалось выполнить discard: " + ex.Message, LogLevel.Warning, null, null);
            }
        }

        private static async Task SafeLogoutAsync(CheckpointApiClient client, IProgress<WorkflowProgress> progress)
        {
            if (!client.IsLoggedIn)
            {
                return;
            }
            try
            {
                using (var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15)))
                {
                    await client.LogoutAsync(cts.Token).ConfigureAwait(false);
                }
                Report(progress, "Сессия Check Point закрыта (logout OK).", LogLevel.Info, null, null);
            }
            catch (Exception ex)
            {
                Report(progress, "Предупреждение при закрытии сессии (logout): " + ex.Message, LogLevel.Warning, null, null);
            }
        }

        private static string FormatTaskDetails(TaskStatusResult status)
        {
            var parts = new List<string>();
            if (!string.IsNullOrWhiteSpace(status.Comments))
            {
                parts.Add(status.Comments);
            }
            if (status.Details != null && status.Details.Count > 0)
            {
                parts.Add(string.Join("; ", status.Details.ToArray()));
            }
            return parts.Count > 0 ? string.Join(" | ", parts.ToArray()) : "Дополнительные сведения отсутствуют.";
        }

        private static void Report(
            IProgress<WorkflowProgress> progress,
            string message,
            LogLevel level,
            int? percent,
            string stepTitle)
        {
            if (progress != null)
            {
                progress.Report(new WorkflowProgress(message, level, percent, stepTitle));
            }
        }
    }
}
