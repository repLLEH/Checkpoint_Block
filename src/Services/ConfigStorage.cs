using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Web.Script.Serialization;
using CheckpointBlocker.Models;

namespace CheckpointBlocker.Services
{
    public class ConfigStorage
    {
        private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("CheckpointBlocker.DPAPI.v1");
        private readonly string _configPath;
        private readonly JavaScriptSerializer _serializer;

        public ConfigStorage()
            : this(GetDefaultConfigPath())
        {
        }

        public ConfigStorage(string configPath)
        {
            _configPath = configPath;
            _serializer = new JavaScriptSerializer();
        }

        public string ConfigPath
        {
            get { return _configPath; }
        }

        public static string GetDefaultConfigPath()
        {
            string appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            return Path.Combine(appData, "CheckpointBlocker", "config.json");
        }

        public AppConfig Load()
        {
            var config = new AppConfig();
            if (!File.Exists(_configPath))
            {
                return config;
            }

            try
            {
                string json = File.ReadAllText(_configPath, Encoding.UTF8);
                var data = _serializer.Deserialize<Dictionary<string, object>>(json);
                if (data == null)
                {
                    return config;
                }

                config.ServerUrl = GetString(data, "ServerUrl", config.ServerUrl);
                int authModeVal = GetInt(data, "AuthMode", (int)config.AuthMode);
                config.AuthMode = Enum.IsDefined(typeof(AuthMode), authModeVal) ? (AuthMode)authModeVal : AuthMode.ApiKey;
                config.ApiKey = UnprotectString(GetString(data, "ApiKeyProtected", string.Empty));
                config.Username = GetString(data, "Username", config.Username);
                config.Password = UnprotectString(GetString(data, "PasswordProtected", string.Empty));
                config.Domain = GetString(data, "Domain", config.Domain);
                config.IgnoreSslErrors = GetBool(data, "IgnoreSslErrors", config.IgnoreSslErrors);

                config.GroupName = GetString(data, "GroupName", config.GroupName);
                config.HostNamePrefix = GetString(data, "HostNamePrefix", config.HostNamePrefix);
                config.HostComment = GetString(data, "HostComment", config.HostComment);
                config.AddExistingHostToGroup = GetBool(data, "AddExistingHostToGroup", config.AddExistingHostToGroup);
                config.IgnoreWarnings = GetBool(data, "IgnoreWarnings", config.IgnoreWarnings);

                config.InstallPolicy = GetBool(data, "InstallPolicy", config.InstallPolicy);
                config.PolicyPackage = GetString(data, "PolicyPackage", config.PolicyPackage);
                config.Targets = GetString(data, "Targets", config.Targets);
                config.PolicyAccess = GetBool(data, "PolicyAccess", config.PolicyAccess);
                config.PolicyThreatPrevention = GetBool(data, "PolicyThreatPrevention", config.PolicyThreatPrevention);
                config.PolicyQos = GetBool(data, "PolicyQos", config.PolicyQos);

                config.RequestTimeoutSeconds = GetInt(data, "RequestTimeoutSeconds", config.RequestTimeoutSeconds);
                config.TaskPollIntervalMs = GetInt(data, "TaskPollIntervalMs", config.TaskPollIntervalMs);
                config.PublishTimeoutSeconds = GetInt(data, "PublishTimeoutSeconds", config.PublishTimeoutSeconds);
                config.InstallPolicyTimeoutSeconds = GetInt(data, "InstallPolicyTimeoutSeconds", config.InstallPolicyTimeoutSeconds);
            }
            catch
            {
                return new AppConfig();
            }

            return config;
        }

        public void Save(AppConfig config)
        {
            if (config == null)
            {
                throw new ArgumentNullException("config");
            }

            string directory = Path.GetDirectoryName(_configPath);
            if (!string.IsNullOrEmpty(directory) && !Directory.Exists(directory))
            {
                Directory.CreateDirectory(directory);
            }

            var data = new Dictionary<string, object>();
            data["ServerUrl"] = config.ServerUrl ?? string.Empty;
            data["AuthMode"] = (int)config.AuthMode;
            data["ApiKeyProtected"] = ProtectString(config.ApiKey);
            data["Username"] = config.Username ?? string.Empty;
            data["PasswordProtected"] = ProtectString(config.Password);
            data["Domain"] = config.Domain ?? string.Empty;
            data["IgnoreSslErrors"] = config.IgnoreSslErrors;

            data["GroupName"] = config.GroupName ?? string.Empty;
            data["HostNamePrefix"] = config.HostNamePrefix ?? string.Empty;
            data["HostComment"] = config.HostComment ?? string.Empty;
            data["AddExistingHostToGroup"] = config.AddExistingHostToGroup;
            data["IgnoreWarnings"] = config.IgnoreWarnings;

            data["InstallPolicy"] = config.InstallPolicy;
            data["PolicyPackage"] = config.PolicyPackage ?? string.Empty;
            data["Targets"] = config.Targets ?? string.Empty;
            data["PolicyAccess"] = config.PolicyAccess;
            data["PolicyThreatPrevention"] = config.PolicyThreatPrevention;
            data["PolicyQos"] = config.PolicyQos;

            data["RequestTimeoutSeconds"] = config.RequestTimeoutSeconds;
            data["TaskPollIntervalMs"] = config.TaskPollIntervalMs;
            data["PublishTimeoutSeconds"] = config.PublishTimeoutSeconds;
            data["InstallPolicyTimeoutSeconds"] = config.InstallPolicyTimeoutSeconds;

            string json = _serializer.Serialize(data);
            File.WriteAllText(_configPath, json, Encoding.UTF8);
        }

        private static string ProtectString(string plainText)
        {
            if (string.IsNullOrEmpty(plainText))
            {
                return string.Empty;
            }
            byte[] plainBytes = Encoding.UTF8.GetBytes(plainText);
            byte[] protectedBytes = ProtectedData.Protect(plainBytes, Entropy, DataProtectionScope.CurrentUser);
            return Convert.ToBase64String(protectedBytes);
        }

        private static string UnprotectString(string protectedBase64)
        {
            if (string.IsNullOrEmpty(protectedBase64))
            {
                return string.Empty;
            }
            try
            {
                byte[] protectedBytes = Convert.FromBase64String(protectedBase64);
                byte[] plainBytes = ProtectedData.Unprotect(protectedBytes, Entropy, DataProtectionScope.CurrentUser);
                return Encoding.UTF8.GetString(plainBytes);
            }
            catch
            {
                return string.Empty;
            }
        }

        private static string GetString(Dictionary<string, object> dict, string key, string defaultValue)
        {
            object value;
            if (dict.TryGetValue(key, out value) && value != null)
            {
                return value.ToString();
            }
            return defaultValue;
        }

        private static bool GetBool(Dictionary<string, object> dict, string key, bool defaultValue)
        {
            object value;
            if (dict.TryGetValue(key, out value) && value != null)
            {
                if (value is bool)
                {
                    return (bool)value;
                }
                bool parsed;
                if (bool.TryParse(value.ToString(), out parsed))
                {
                    return parsed;
                }
            }
            return defaultValue;
        }

        private static int GetInt(Dictionary<string, object> dict, string key, int defaultValue)
        {
            object value;
            if (dict.TryGetValue(key, out value) && value != null)
            {
                if (value is int)
                {
                    return (int)value;
                }
                int parsed;
                if (int.TryParse(value.ToString(), out parsed))
                {
                    return parsed;
                }
            }
            return defaultValue;
        }
    }
}
