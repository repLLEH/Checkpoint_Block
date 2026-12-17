using System;
using System.Collections.Generic;

namespace CheckpointBlocker.Models
{
    public enum AuthMode
    {
        ApiKey = 0,
        UsernamePassword = 1
    }

    public class AppConfig
    {
        public const string FixedServerUrl = "https://172.17.0.12";
        // ДОБАВИТЬ ЗАПРЕЩЁННЫЕ АДРЕСА ЗДЕСЬ. Каждый новый адрес — отдельная строка в кавычках.
        public static readonly string[] ForbiddenAddresses = new string[]
        {
            "172.17.0.12",
        };
        public const string FixedGroupName = "Block Group";
        public const string FixedPolicyPackage = "GO_TEST";
        public const string FixedPolicyTarget = "CP_GW";

        // ЗАШИТЬ API-КЛЮЧ ЗДЕСЬ: вставьте ключ Check Point между кавычками.
        public const string EmbeddedApiKey = "";

        public string ServerUrl { get; set; }
        public AuthMode AuthMode { get; set; }
        public string ApiKey { get; set; }
        public string Username { get; set; }
        public string Password { get; set; }
        public string Domain { get; set; }
        public bool IgnoreSslErrors { get; set; }

        public string GroupName { get; set; }
        public string HostNamePrefix { get; set; }
        public string HostComment { get; set; }
        public bool AddExistingHostToGroup { get; set; }
        public bool IgnoreWarnings { get; set; }

        public bool InstallPolicy { get; set; }
        public string PolicyPackage { get; set; }
        public string Targets { get; set; }
        public bool PolicyAccess { get; set; }
        public bool PolicyThreatPrevention { get; set; }
        public bool PolicyQos { get; set; }

        public int RequestTimeoutSeconds { get; set; }
        public int TaskPollIntervalMs { get; set; }
        public int PublishTimeoutSeconds { get; set; }
        public int InstallPolicyTimeoutSeconds { get; set; }

        public AppConfig()
        {
            ServerUrl = FixedServerUrl;
            AuthMode = AuthMode.ApiKey;
            ApiKey = EmbeddedApiKey;
            Username = string.Empty;
            Password = string.Empty;
            Domain = string.Empty;
            IgnoreSslErrors = true;

            GroupName = FixedGroupName;
            HostNamePrefix = string.Empty;
            HostComment = string.Empty;
            AddExistingHostToGroup = true;
            IgnoreWarnings = true;

            InstallPolicy = true;
            PolicyPackage = FixedPolicyPackage;
            Targets = FixedPolicyTarget;
            PolicyAccess = true;
            PolicyThreatPrevention = false;
            PolicyQos = false;

            RequestTimeoutSeconds = 60;
            TaskPollIntervalMs = 2000;
            PublishTimeoutSeconds = 180;
            InstallPolicyTimeoutSeconds = 600;
        }

        public void ApplyFixedTarget()
        {
            ServerUrl = FixedServerUrl;
            AuthMode = AuthMode.ApiKey;
            Username = string.Empty;
            Password = string.Empty;
            Domain = string.Empty;
            IgnoreSslErrors = true;
            GroupName = FixedGroupName;
            HostNamePrefix = string.Empty;
            HostComment = string.Empty;
            AddExistingHostToGroup = true;
            IgnoreWarnings = true;
            InstallPolicy = true;
            PolicyPackage = FixedPolicyPackage;
            Targets = FixedPolicyTarget;
            PolicyAccess = true;
            PolicyThreatPrevention = false;
            PolicyQos = false;
            ApiKey = EmbeddedApiKey;
        }

        public List<string> GetParsedTargets()
        {
            var result = new List<string>();
            if (string.IsNullOrWhiteSpace(Targets))
            {
                return result;
            }

            string[] parts = Targets.Split(new[] { ',', ';', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
            for (int i = 0; i < parts.Length; i++)
            {
                string trimmed = parts[i].Trim();
                if (!string.IsNullOrEmpty(trimmed) && !result.Contains(trimmed))
                {
                    result.Add(trimmed);
                }
            }
            return result;
        }
    }
}
