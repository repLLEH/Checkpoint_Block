using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using CheckpointBlocker.Models;

namespace CheckpointBlocker.Services
{
    public class CheckpointApiClient : IDisposable
    {
        private readonly string _webApiBaseUrl;
        private readonly HttpClient _httpClient;
        private readonly JavaScriptSerializer _serializer;
        private string _sid;
        private bool _disposed;

        public CheckpointApiClient(string serverUrl, bool ignoreSslErrors, int timeoutSeconds)
        {
            _webApiBaseUrl = NormalizeBaseUrl(serverUrl);
            _serializer = new JavaScriptSerializer();
            _serializer.MaxJsonLength = int.MaxValue;

            var handler = new WebRequestHandler();
            if (ignoreSslErrors)
            {
                handler.ServerCertificateValidationCallback = AcceptAllCertificates;
            }

            _httpClient = new HttpClient(handler);
            _httpClient.Timeout = TimeSpan.FromSeconds(timeoutSeconds > 0 ? timeoutSeconds : 60);
        }

        public string BaseApiUrl
        {
            get { return _webApiBaseUrl; }
        }

        public bool IsLoggedIn
        {
            get { return !string.IsNullOrEmpty(_sid); }
        }

        public static string NormalizeBaseUrl(string serverUrl)
        {
            if (string.IsNullOrWhiteSpace(serverUrl))
            {
                throw new ArgumentException("Не указан адрес сервера Check Point.", "serverUrl");
            }

            string url = serverUrl.Trim();
            if (!url.StartsWith("https://", StringComparison.OrdinalIgnoreCase) &&
                !url.StartsWith("http://", StringComparison.OrdinalIgnoreCase))
            {
                url = "https://" + url;
            }

            url = url.TrimEnd('/');

            Uri parsed;
            if (!Uri.TryCreate(url, UriKind.Absolute, out parsed))
            {
                throw new ArgumentException("Некорректный URL сервера Check Point: " + serverUrl, "serverUrl");
            }

            if (url.EndsWith("/web_api", StringComparison.OrdinalIgnoreCase))
            {
                return url;
            }

            return url + "/web_api";
        }

        private static bool AcceptAllCertificates(
            object sender,
            X509Certificate certificate,
            X509Chain chain,
            SslPolicyErrors sslPolicyErrors)
        {
            return true;
        }

        public async Task<LoginResult> LoginAsync(AppConfig config, CancellationToken ct)
        {
            var payload = new Dictionary<string, object>();
            if (config.AuthMode == AuthMode.ApiKey)
            {
                if (string.IsNullOrWhiteSpace(config.ApiKey))
                {
                    throw new ArgumentException("Не указан API-ключ.");
                }
                payload["api-key"] = config.ApiKey.Trim();
            }
            else
            {
                if (string.IsNullOrWhiteSpace(config.Username) || string.IsNullOrEmpty(config.Password))
                {
                    throw new ArgumentException("Не указан логин или пароль.");
                }
                payload["user"] = config.Username.Trim();
                payload["password"] = config.Password;
            }

            if (!string.IsNullOrWhiteSpace(config.Domain))
            {
                payload["domain"] = config.Domain.Trim();
            }

            payload["session-name"] = "CheckpointBlockerWin";
            payload["session-description"] = "Host blocking and policy installation via Windows client";

            Dictionary<string, object> response = await PostAsync("login", payload, false, ct).ConfigureAwait(false);
            string sid = GetString(response, "sid");
            if (string.IsNullOrEmpty(sid))
            {
                throw new CheckpointApiException(
                    "login",
                    200,
                    "err_missing_sid",
                    "Сервер Check Point не вернул идентификатор сессии (sid).",
                    _serializer.Serialize(response),
                    null,
                    null);
            }

            _sid = sid;
            return new LoginResult
            {
                Sid = sid,
                Uid = GetString(response, "uid"),
                ApiServerVersion = GetString(response, "api-server-version"),
                SessionTimeout = GetInt(response, "session-timeout", 600)
            };
        }

        public async Task<Dictionary<string, object>> AddHostAsync(
            string hostName,
            string ipAddress,
            string groupName,
            string comments,
            bool ignoreWarnings,
            CancellationToken ct)
        {
            var payload = new Dictionary<string, object>();
            payload["name"] = hostName;
            payload["ip-address"] = ipAddress;
            payload["groups"] = new[] { groupName };

            if (!string.IsNullOrWhiteSpace(comments))
            {
                payload["comments"] = comments.Trim();
            }
            if (ignoreWarnings)
            {
                payload["ignore-warnings"] = true;
            }

            return await PostAsync("add-host", payload, true, ct).ConfigureAwait(false);
        }

        public async Task<Dictionary<string, object>> SetHostAddGroupAsync(
            string hostNameOrUid,
            bool isUid,
            string groupName,
            bool ignoreWarnings,
            CancellationToken ct)
        {
            var payload = new Dictionary<string, object>();
            if (isUid)
            {
                payload["uid"] = hostNameOrUid;
            }
            else
            {
                payload["name"] = hostNameOrUid;
            }

            var groupOp = new Dictionary<string, object>();
            groupOp["add"] = new[] { groupName };
            payload["groups"] = groupOp;

            if (ignoreWarnings)
            {
                payload["ignore-warnings"] = true;
            }

            return await PostAsync("set-host", payload, true, ct).ConfigureAwait(false);
        }

        public async Task<string> FindHostUidByIpAsync(string ipAddress, CancellationToken ct)
        {
            var payload = new Dictionary<string, object>();
            payload["filter"] = ipAddress;
            payload["limit"] = 50;
            payload["details-level"] = "standard";

            Dictionary<string, object> response = await PostAsync("show-hosts", payload, true, ct).ConfigureAwait(false);
            IList objects = GetList(response, "objects");
            if (objects == null)
            {
                return null;
            }

            for (int i = 0; i < objects.Count; i++)
            {
                var obj = objects[i] as Dictionary<string, object>;
                if (obj == null)
                {
                    continue;
                }
                string ipv4 = GetString(obj, "ipv4-address");
                string ipv6 = GetString(obj, "ipv6-address");
                if (string.Equals(ipv4, ipAddress, StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(ipv6, ipAddress, StringComparison.OrdinalIgnoreCase))
                {
                    return GetString(obj, "uid");
                }
            }

            return null;
        }

        public async Task<HostMembership> GetHostMembershipAsync(string ipAddress, string groupName, CancellationToken ct)
        {
            var result = new HostMembership();
            var payload = new Dictionary<string, object>();
            payload["filter"] = ipAddress;
            payload["limit"] = 50;
            payload["details-level"] = "full";

            Dictionary<string, object> response = await PostAsync("show-hosts", payload, true, ct).ConfigureAwait(false);
            IList objects = GetList(response, "objects");
            if (objects != null)
            {
                for (int i = 0; i < objects.Count; i++)
                {
                    var obj = objects[i] as Dictionary<string, object>;
                    if (obj == null || !HostHasIp(obj, ipAddress))
                    {
                        continue;
                    }

                    result.HostExists = true;
                    result.Uid = GetString(obj, "uid");
                    result.Name = GetString(obj, "name");
                    result.IsInGroup = HostListsGroup(obj, groupName);
                    break;
                }
            }

            // show-hosts often omits group membership. The group object is the source of truth.
            await ApplyGroupMembershipAsync(result, ipAddress, groupName, ct).ConfigureAwait(false);
            return result;
        }

        private async Task ApplyGroupMembershipAsync(
            HostMembership result,
            string ipAddress,
            string groupName,
            CancellationToken ct)
        {
            var payload = new Dictionary<string, object>();
            payload["name"] = groupName;
            payload["details-level"] = "full";

            Dictionary<string, object> response = await PostAsync("show-group", payload, true, ct).ConfigureAwait(false);
            IList members = GetList(response, "members");
            if (members == null)
            {
                return;
            }

            for (int i = 0; i < members.Count; i++)
            {
                var member = members[i] as Dictionary<string, object>;
                if (member == null || !MemberMatches(member, ipAddress, result))
                {
                    continue;
                }

                result.IsInGroup = true;
                result.HostExists = true;
                string uid = GetString(member, "uid");
                string name = GetString(member, "name");
                if (!string.IsNullOrEmpty(uid))
                {
                    result.Uid = uid;
                }
                if (!string.IsNullOrEmpty(name))
                {
                    result.Name = name;
                    result.MemberName = name;
                }
                return;
            }
        }

        private static bool HostHasIp(Dictionary<string, object> host, string ipAddress)
        {
            string ipv4 = GetString(host, "ipv4-address");
            string ipv6 = GetString(host, "ipv6-address");
            return string.Equals(ipv4, ipAddress, StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(ipv6, ipAddress, StringComparison.OrdinalIgnoreCase);
        }

        private static bool MemberMatches(Dictionary<string, object> member, string ipAddress, HostMembership host)
        {
            if (HostHasIp(member, ipAddress))
            {
                return true;
            }

            string name = GetString(member, "name");
            string uid = GetString(member, "uid");
            if (string.Equals(name, ipAddress, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
            if (host != null && host.HostExists)
            {
                if (!string.IsNullOrEmpty(host.Uid) && string.Equals(uid, host.Uid, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
                if (!string.IsNullOrEmpty(host.Name) && string.Equals(name, host.Name, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
            return false;
        }

        private static bool HostListsGroup(Dictionary<string, object> host, string groupName)
        {
            IList groups = GetList(host, "groups");
            if (groups == null)
            {
                return false;
            }

            for (int i = 0; i < groups.Count; i++)
            {
                var group = groups[i] as Dictionary<string, object>;
                if (group == null)
                {
                    continue;
                }
                string name = GetString(group, "name");
                if (string.Equals(name, groupName, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }

            return false;
        }

        public async Task<Dictionary<string, object>> AddMemberToGroupAsync(
            string groupName,
            string memberUidOrName,
            bool ignoreWarnings,
            CancellationToken ct)
        {
            var payload = new Dictionary<string, object>();
            payload["name"] = groupName;

            var membersOp = new Dictionary<string, object>();
            membersOp["add"] = new[] { memberUidOrName };
            payload["members"] = membersOp;

            if (ignoreWarnings)
            {
                payload["ignore-warnings"] = true;
            }

            return await PostAsync("set-group", payload, true, ct).ConfigureAwait(false);
        }

        public async Task<Dictionary<string, object>> RemoveMemberFromGroupAsync(
            string groupName,
            string memberUidOrName,
            bool ignoreWarnings,
            CancellationToken ct)
        {
            var payload = new Dictionary<string, object>();
            payload["name"] = groupName;

            var membersOp = new Dictionary<string, object>();
            membersOp["remove"] = new[] { memberUidOrName };
            payload["members"] = membersOp;

            if (ignoreWarnings)
            {
                payload["ignore-warnings"] = true;
            }

            return await PostAsync("set-group", payload, true, ct).ConfigureAwait(false);
        }

        public async Task<string> PublishAsync(CancellationToken ct)
        {
            var payload = new Dictionary<string, object>();
            Dictionary<string, object> response = await PostAsync("publish", payload, true, ct).ConfigureAwait(false);
            return GetString(response, "task-id");
        }

        public async Task<string> InstallPolicyAsync(
            string policyPackage,
            List<string> targets,
            bool access,
            bool threatPrevention,
            bool qos,
            CancellationToken ct)
        {
            var payload = new Dictionary<string, object>();
            payload["policy-package"] = policyPackage;
            payload["access"] = access;
            payload["threat-prevention"] = threatPrevention;
            payload["qos"] = qos;
            payload["targets"] = targets.ToArray();

            Dictionary<string, object> response = await PostAsync("install-policy", payload, true, ct).ConfigureAwait(false);
            return GetString(response, "task-id");
        }

        public async Task<TaskStatusResult> ShowTaskAsync(string taskId, CancellationToken ct)
        {
            var payload = new Dictionary<string, object>();
            payload["task-id"] = taskId;
            payload["details-level"] = "full";

            Dictionary<string, object> response = await PostAsync("show-task", payload, true, ct).ConfigureAwait(false);
            IList tasks = GetList(response, "tasks");
            if (tasks == null || tasks.Count == 0)
            {
                throw new CheckpointApiException(
                    "show-task",
                    200,
                    "err_task_not_found",
                    "Задача " + taskId + " не найдена в ответе Check Point.",
                    _serializer.Serialize(response),
                    null,
                    null);
            }

            var taskObj = tasks[0] as Dictionary<string, object>;
            if (taskObj == null)
            {
                throw new CheckpointApiException(
                    "show-task",
                    200,
                    "err_invalid_task_format",
                    "Некорректный формат задачи в ответе show-task.",
                    _serializer.Serialize(response),
                    null,
                    null);
            }

            var result = new TaskStatusResult
            {
                TaskId = GetString(taskObj, "task-id") ?? taskId,
                TaskName = GetString(taskObj, "task-name") ?? string.Empty,
                Status = GetString(taskObj, "status") ?? "unknown",
                ProgressPercentage = GetInt(taskObj, "progress-percentage", 0),
                Comments = GetString(taskObj, "comments") ?? string.Empty
            };

            IList taskDetails = GetList(taskObj, "task-details");
            if (taskDetails != null)
            {
                for (int i = 0; i < taskDetails.Count; i++)
                {
                    var detail = taskDetails[i] as Dictionary<string, object>;
                    if (detail == null)
                    {
                        continue;
                    }
                    string desc = GetString(detail, "statusDescription");
                    string code = GetString(detail, "statusCode");
                    string fault = GetString(detail, "fault-message");
                    if (!string.IsNullOrWhiteSpace(fault))
                    {
                        result.Details.Add(fault);
                    }
                    else if (!string.IsNullOrWhiteSpace(desc))
                    {
                        result.Details.Add(string.IsNullOrWhiteSpace(code) ? desc : string.Format("[{0}] {1}", code, desc));
                    }
                }
            }

            return result;
        }

        public async Task<TaskStatusResult> WaitForTaskAsync(
            string taskId,
            int pollIntervalMs,
            int timeoutSeconds,
            Action<TaskStatusResult> onPoll,
            CancellationToken ct)
        {
            if (pollIntervalMs < 200)
            {
                pollIntervalMs = 200;
            }
            if (timeoutSeconds < 10)
            {
                timeoutSeconds = 10;
            }

            var sw = Stopwatch.StartNew();
            while (true)
            {
                ct.ThrowIfCancellationRequested();

                TaskStatusResult status = await ShowTaskAsync(taskId, ct).ConfigureAwait(false);
                if (onPoll != null)
                {
                    onPoll(status);
                }

                if (!status.IsInProgress())
                {
                    return status;
                }

                if (sw.Elapsed.TotalSeconds >= timeoutSeconds)
                {
                    throw new TimeoutException(
                        string.Format("Превышено время ожидания задачи {0} ({1} сек). Последний прогресс: {2}%.",
                            taskId, timeoutSeconds, status.ProgressPercentage));
                }

                await Task.Delay(pollIntervalMs, ct).ConfigureAwait(false);
            }
        }

        public async Task DiscardAsync(CancellationToken ct)
        {
            if (!IsLoggedIn)
            {
                return;
            }
            await PostAsync("discard", new Dictionary<string, object>(), true, ct).ConfigureAwait(false);
        }

        public async Task LogoutAsync(CancellationToken ct)
        {
            if (!IsLoggedIn)
            {
                return;
            }
            try
            {
                await PostAsync("logout", new Dictionary<string, object>(), true, ct).ConfigureAwait(false);
            }
            finally
            {
                _sid = null;
            }
        }

        public async Task<List<string>> ShowGroupsAsync(CancellationToken ct)
        {
            return await FetchNamedObjectsAsync("show-groups", "objects", ct).ConfigureAwait(false);
        }

        public async Task<List<string>> ShowPackagesAsync(CancellationToken ct)
        {
            return await FetchNamedObjectsAsync("show-packages", "packages", ct).ConfigureAwait(false);
        }

        public async Task<List<string>> ShowGatewaysAndServersAsync(CancellationToken ct)
        {
            return await FetchNamedObjectsAsync("show-gateways-and-servers", "objects", ct).ConfigureAwait(false);
        }

        private async Task<List<string>> FetchNamedObjectsAsync(string command, string listKey, CancellationToken ct)
        {
            var payload = new Dictionary<string, object>();
            payload["limit"] = 500;
            payload["details-level"] = "standard";

            Dictionary<string, object> response = await PostAsync(command, payload, true, ct).ConfigureAwait(false);
            var names = new List<string>();
            IList items = GetList(response, listKey);
            if (items != null)
            {
                for (int i = 0; i < items.Count; i++)
                {
                    var item = items[i] as Dictionary<string, object>;
                    if (item == null)
                    {
                        continue;
                    }
                    string name = GetString(item, "name");
                    if (!string.IsNullOrWhiteSpace(name) && !names.Contains(name))
                    {
                        names.Add(name);
                    }
                }
            }
            names.Sort(StringComparer.OrdinalIgnoreCase);
            return names;
        }

        private async Task<Dictionary<string, object>> PostAsync(
            string command,
            Dictionary<string, object> payload,
            bool requireSid,
            CancellationToken ct)
        {
            if (requireSid && string.IsNullOrEmpty(_sid))
            {
                throw new InvalidOperationException("Отсутствует активная сессия Check Point (sid).");
            }

            string url = _webApiBaseUrl + "/" + command.TrimStart('/');
            string jsonBody = _serializer.Serialize(payload ?? new Dictionary<string, object>());

            using (var request = new HttpRequestMessage(HttpMethod.Post, url))
            {
                request.Content = new StringContent(jsonBody, Encoding.UTF8, "application/json");
                if (requireSid)
                {
                    request.Headers.Add("X-chkp-sid", _sid);
                }

                using (HttpResponseMessage response = await _httpClient.SendAsync(request, ct).ConfigureAwait(false))
                {
                    string rawText = await response.Content.ReadAsStringAsync().ConfigureAwait(false);
                    Dictionary<string, object> parsed = TryParseJsonObject(rawText);

                    if (!response.IsSuccessStatusCode)
                    {
                        throw BuildApiException(command, (int)response.StatusCode, rawText, parsed);
                    }

                    return parsed ?? new Dictionary<string, object>();
                }
            }
        }

        private CheckpointApiException BuildApiException(
            string command,
            int statusCode,
            string rawText,
            Dictionary<string, object> parsed)
        {
            string errorCode = string.Empty;
            string message = string.Format("HTTP {0} при выполнении команды '{1}'.", statusCode, command);
            var blockingErrors = new List<string>();
            var warnings = new List<string>();

            if (parsed != null)
            {
                string code = GetString(parsed, "code");
                string msg = GetString(parsed, "message");
                if (!string.IsNullOrEmpty(code))
                {
                    errorCode = code;
                }
                if (!string.IsNullOrEmpty(msg))
                {
                    message = msg;
                }

                ExtractMessages(parsed, "blocking-errors", blockingErrors);
                ExtractMessages(parsed, "errors", blockingErrors);
                ExtractMessages(parsed, "warnings", warnings);

                if (blockingErrors.Count > 0)
                {
                    message = message + " | " + string.Join("; ", blockingErrors.ToArray());
                }
            }
            else if (!string.IsNullOrWhiteSpace(rawText))
            {
                string snippet = rawText.Length > 300 ? rawText.Substring(0, 300) + "..." : rawText;
                message = message + " Ответ сервера: " + snippet;
            }

            return new CheckpointApiException(
                command,
                statusCode,
                errorCode,
                message,
                rawText,
                blockingErrors,
                warnings);
        }

        private static void ExtractMessages(Dictionary<string, object> parsed, string key, List<string> target)
        {
            IList items = GetList(parsed, key);
            if (items == null)
            {
                return;
            }

            for (int i = 0; i < items.Count; i++)
            {
                var item = items[i] as Dictionary<string, object>;
                if (item != null)
                {
                    string m = GetString(item, "message");
                    if (!string.IsNullOrWhiteSpace(m) && !target.Contains(m))
                    {
                        target.Add(m);
                    }
                }
                else if (items[i] != null)
                {
                    string m = items[i].ToString();
                    if (!string.IsNullOrWhiteSpace(m) && !target.Contains(m))
                    {
                        target.Add(m);
                    }
                }
            }
        }

        private Dictionary<string, object> TryParseJsonObject(string raw)
        {
            if (string.IsNullOrWhiteSpace(raw))
            {
                return null;
            }
            try
            {
                return _serializer.Deserialize<Dictionary<string, object>>(raw);
            }
            catch
            {
                return null;
            }
        }

        private static string GetString(Dictionary<string, object> dict, string key)
        {
            if (dict == null)
            {
                return null;
            }
            object val;
            if (dict.TryGetValue(key, out val) && val != null)
            {
                return val.ToString();
            }
            return null;
        }

        private static int GetInt(Dictionary<string, object> dict, string key, int defaultValue)
        {
            if (dict == null)
            {
                return defaultValue;
            }
            object val;
            if (dict.TryGetValue(key, out val) && val != null)
            {
                if (val is int)
                {
                    return (int)val;
                }
                int parsed;
                if (int.TryParse(val.ToString(), out parsed))
                {
                    return parsed;
                }
            }
            return defaultValue;
        }

        private static IList GetList(Dictionary<string, object> dict, string key)
        {
            if (dict == null)
            {
                return null;
            }
            object val;
            if (dict.TryGetValue(key, out val))
            {
                return val as IList;
            }
            return null;
        }

        public void Dispose()
        {
            if (!_disposed)
            {
                _httpClient.Dispose();
                _disposed = true;
            }
        }
    }
}
