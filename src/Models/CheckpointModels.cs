using System;
using System.Collections.Generic;

namespace CheckpointBlocker.Models
{
    public enum LogLevel
    {
        Info,
        Success,
        Warning,
        Error
    }

    public class WorkflowProgress
    {
        public string Message { get; set; }
        public LogLevel Level { get; set; }
        public int? Percent { get; set; }
        public string StepTitle { get; set; }

        public WorkflowProgress(string message, LogLevel level, int? percent, string stepTitle)
        {
            Message = message;
            Level = level;
            Percent = percent;
            StepTitle = stepTitle;
        }
    }

    public class CheckpointApiException : Exception
    {
        public int StatusCode { get; private set; }
        public string ErrorCode { get; private set; }
        public string Command { get; private set; }
        public string RawResponse { get; private set; }
        public List<string> BlockingErrors { get; private set; }
        public List<string> Warnings { get; private set; }

        public CheckpointApiException(
            string command,
            int statusCode,
            string errorCode,
            string message,
            string rawResponse,
            List<string> blockingErrors,
            List<string> warnings)
            : base(message)
        {
            Command = command;
            StatusCode = statusCode;
            ErrorCode = errorCode ?? string.Empty;
            RawResponse = rawResponse ?? string.Empty;
            BlockingErrors = blockingErrors ?? new List<string>();
            Warnings = warnings ?? new List<string>();
        }

        public bool IsDuplicateObjectError()
        {
            string combined = (Message + " " + string.Join(" ", BlockingErrors.ToArray())).ToLowerInvariant();
            if (ErrorCode.Equals("err_validation_failed", StringComparison.OrdinalIgnoreCase) ||
                ErrorCode.Equals("generic_err_object_already_exists", StringComparison.OrdinalIgnoreCase))
            {
                if (combined.Contains("more than one object named") ||
                    combined.Contains("already exists") ||
                    combined.Contains("object with the same") ||
                    combined.Contains("duplicate"))
                {
                    return true;
                }
            }
            return false;
        }
    }

    public class LoginResult
    {
        public string Sid { get; set; }
        public string Uid { get; set; }
        public string ApiServerVersion { get; set; }
        public int SessionTimeout { get; set; }
    }

    public class TaskStatusResult
    {
        public string TaskId { get; set; }
        public string TaskName { get; set; }
        public string Status { get; set; }
        public int ProgressPercentage { get; set; }
        public string Comments { get; set; }
        public List<string> Details { get; set; }

        public TaskStatusResult()
        {
            Details = new List<string>();
        }

        public bool IsInProgress()
        {
            return string.Equals(Status, "in progress", StringComparison.OrdinalIgnoreCase);
        }

        public bool IsSucceeded()
        {
            return string.Equals(Status, "succeeded", StringComparison.OrdinalIgnoreCase);
        }

        public bool IsPartiallySucceeded()
        {
            return string.Equals(Status, "partially succeeded", StringComparison.OrdinalIgnoreCase);
        }
    }

    public class ServerObjectsResult
    {
        public List<string> Groups { get; set; }
        public List<string> Packages { get; set; }
        public List<string> Gateways { get; set; }

        public ServerObjectsResult()
        {
            Groups = new List<string>();
            Packages = new List<string>();
            Gateways = new List<string>();
        }
    }

    public enum WorkflowAction
    {
        AddToGroup = 0,
        RemoveFromGroup = 1
    }

    public class BlockWorkflowRequest
    {
        public AppConfig Config { get; set; }
        public WorkflowAction Action { get; set; }
        public List<string> IpAddresses { get; set; }

        public BlockWorkflowRequest()
        {
            IpAddresses = new List<string>();
        }
    }

    public class HostMembership
    {
        public bool HostExists { get; set; }
        public bool IsInGroup { get; set; }
        public string Uid { get; set; }
        public string Name { get; set; }
        public string MemberName { get; set; }
    }

    public class BlockWorkflowResult
    {
        public bool Success { get; set; }
        public bool PartiallySucceeded { get; set; }
        public bool NoChanges { get; set; }
        public int HostsCreated { get; set; }
        public int HostsUpdated { get; set; }
        public int HostsRemoved { get; set; }
        public string PublishTaskId { get; set; }
        public string InstallPolicyTaskId { get; set; }
        public string Summary { get; set; }
    }
}
