using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using CheckpointBlocker.Models;
using CheckpointBlocker.Services;

namespace CheckpointBlocker.Tests
{
    internal class MockCheckpointServer : IDisposable
    {
        private readonly HttpListener _listener;
        private readonly CancellationTokenSource _cts;
        private readonly Task _loopTask;
        private readonly JavaScriptSerializer _serializer = new JavaScriptSerializer();
        private readonly object _lock = new object();

        public string BaseUrl { get; private set; }
        public List<string> CallLog { get; private set; }
        public Dictionary<string, Dictionary<string, object>> LastPayloads { get; private set; }

        public bool FailAddHostAsDuplicate { get; set; }
        public bool FailSetHostNotFound { get; set; }
        public bool IncludeHostInSearch { get; set; }
        public bool HostIsInGroup { get; set; }
        public string FailOnSecondIp { get; set; }
        public string ExpectedSid { get; set; }

        private int _publishPollCount;
        private int _installPollCount;
        private string _lastShownHostIp;

        public MockCheckpointServer()
        {
            int port = GetFreeTcpPort();
            BaseUrl = string.Format("http://127.0.0.1:{0}", port);
            CallLog = new List<string>();
            LastPayloads = new Dictionary<string, Dictionary<string, object>>();
            ExpectedSid = "mock-sid-987654321";

            _listener = new HttpListener();
            _listener.Prefixes.Add(BaseUrl + "/");
            _listener.Start();

            _cts = new CancellationTokenSource();
            _loopTask = Task.Run(delegate { ListenLoop(); });
        }

        private static int GetFreeTcpPort()
        {
            var l = new TcpListener(IPAddress.Loopback, 0);
            l.Start();
            int port = ((IPEndPoint)l.LocalEndpoint).Port;
            l.Stop();
            return port;
        }

        private void ListenLoop()
        {
            while (!_cts.IsCancellationRequested)
            {
                HttpListenerContext ctx = null;
                try
                {
                    ctx = _listener.GetContext();
                }
                catch
                {
                    break;
                }

                try
                {
                    HandleRequest(ctx);
                }
                catch (Exception ex)
                {
                    WriteJson(ctx.Response, 500, new Dictionary<string, object>
                    {
                        { "code", "mock_error" },
                        { "message", ex.Message }
                    });
                }
            }
        }

        private void HandleRequest(HttpListenerContext ctx)
        {
            string path = ctx.Request.Url.AbsolutePath.TrimEnd('/');
            string command = path.StartsWith("/web_api/", StringComparison.OrdinalIgnoreCase)
                ? path.Substring("/web_api/".Length)
                : path.TrimStart('/');

            string bodyText;
            using (var reader = new StreamReader(ctx.Request.InputStream, Encoding.UTF8))
            {
                bodyText = reader.ReadToEnd();
            }

            Dictionary<string, object> payload = string.IsNullOrWhiteSpace(bodyText)
                ? new Dictionary<string, object>()
                : _serializer.Deserialize<Dictionary<string, object>>(bodyText);

            lock (_lock)
            {
                CallLog.Add(command);
                LastPayloads[command] = payload;
            }

            if (command == "login")
            {
                object apiKey;
                if (!payload.TryGetValue("api-key", out apiKey) || string.IsNullOrWhiteSpace(apiKey as string))
                {
                    WriteJson(ctx.Response, 401, new Dictionary<string, object>
                    {
                        { "code", "err_login_failed" },
                        { "message", "Authentication failed" }
                    });
                    return;
                }

                WriteJson(ctx.Response, 200, new Dictionary<string, object>
                {
                    { "uid", "session-uid-1" },
                    { "sid", ExpectedSid },
                    { "api-server-version", "1.9" },
                    { "session-timeout", 600 }
                });
                return;
            }

            string sid = ctx.Request.Headers["X-chkp-sid"];
            if (sid != ExpectedSid)
            {
                WriteJson(ctx.Response, 401, new Dictionary<string, object>
                {
                    { "code", "err_session_expired" },
                    { "message", "Invalid or missing X-chkp-sid header" }
                });
                return;
            }

            if (command == "add-host")
            {
                string ip = payload.ContainsKey("ip-address") ? payload["ip-address"].ToString() : string.Empty;
                if (!string.IsNullOrEmpty(FailOnSecondIp) && ip == FailOnSecondIp)
                {
                    WriteJson(ctx.Response, 400, new Dictionary<string, object>
                    {
                        { "code", "generic_err_object_locked" },
                        { "message", "Object is locked by another session" }
                    });
                    return;
                }

                if (FailAddHostAsDuplicate)
                {
                    WriteJson(ctx.Response, 400, new Dictionary<string, object>
                    {
                        { "code", "err_validation_failed" },
                        { "message", "Validation failed with 1 blocking-error" },
                        { "blocking-errors", new[] { new Dictionary<string, object> { { "message", "More than one object named '" + ip + "' exists." } } } }
                    });
                    return;
                }

                WriteJson(ctx.Response, 200, new Dictionary<string, object>
                {
                    { "uid", "host-uid-" + ip },
                    { "name", payload["name"] },
                    { "ipv4-address", ip }
                });
                return;
            }

            if (command == "set-host")
            {
                if (FailSetHostNotFound)
                {
                    WriteJson(ctx.Response, 404, new Dictionary<string, object>
                    {
                        { "code", "generic_err_object_not_found" },
                        { "message", "Requested object not found" }
                    });
                    return;
                }

                WriteJson(ctx.Response, 200, new Dictionary<string, object>
                {
                    { "uid", "existing-host-uid" },
                    { "name", payload.ContainsKey("name") ? payload["name"] : "existing" }
                });
                return;
            }

            if (command == "show-hosts")
            {
                if (!IncludeHostInSearch)
                {
                    WriteJson(ctx.Response, 200, new Dictionary<string, object>
                    {
                        { "objects", new object[0] }
                    });
                    return;
                }

                string filter = payload.ContainsKey("filter") ? payload["filter"].ToString() : string.Empty;
                _lastShownHostIp = filter;
                var host = new Dictionary<string, object>
                {
                    { "uid", "other-name-host-uid" },
                    { "name", "LegacyHost_" + filter },
                    { "ipv4-address", filter }
                };

                WriteJson(ctx.Response, 200, new Dictionary<string, object>
                {
                    { "objects", new[] { host } }
                });
                return;
            }

            if (command == "show-group")
            {
                if (!HostIsInGroup)
                {
                    WriteJson(ctx.Response, 200, new Dictionary<string, object>
                    {
                        { "members", new object[0] }
                    });
                    return;
                }

                string ip = string.IsNullOrEmpty(_lastShownHostIp) ? "47.97.10.196" : _lastShownHostIp;
                var member = new Dictionary<string, object>
                {
                    { "uid", "other-name-host-uid" },
                    { "name", "LegacyHost_" + ip },
                    { "type", "host" },
                    { "ipv4-address", ip }
                };
                WriteJson(ctx.Response, 200, new Dictionary<string, object>
                {
                    { "members", new[] { member } }
                });
                return;
            }

            if (command == "set-group")
            {
                WriteJson(ctx.Response, 200, new Dictionary<string, object>
                {
                    { "uid", "group-uid-1" },
                    { "name", payload["name"] }
                });
                return;
            }

            if (command == "publish")
            {
                WriteJson(ctx.Response, 200, new Dictionary<string, object>
                {
                    { "task-id", "publish-task-001" }
                });
                return;
            }

            if (command == "install-policy")
            {
                WriteJson(ctx.Response, 200, new Dictionary<string, object>
                {
                    { "task-id", "install-task-002" }
                });
                return;
            }

            if (command == "show-task")
            {
                string taskId = payload["task-id"].ToString();
                if (taskId == "publish-task-001")
                {
                    _publishPollCount++;
                    bool done = _publishPollCount >= 2;
                    WriteJson(ctx.Response, 200, new Dictionary<string, object>
                    {
                        {
                            "tasks",
                            new[]
                            {
                                new Dictionary<string, object>
                                {
                                    { "task-id", taskId },
                                    { "task-name", "Publish operation" },
                                    { "status", done ? "succeeded" : "in progress" },
                                    { "progress-percentage", done ? 100 : 50 }
                                }
                            }
                        }
                    });
                    return;
                }

                if (taskId == "install-task-002")
                {
                    _installPollCount++;
                    bool done = _installPollCount >= 2;
                    WriteJson(ctx.Response, 200, new Dictionary<string, object>
                    {
                        {
                            "tasks",
                            new[]
                            {
                                new Dictionary<string, object>
                                {
                                    { "task-id", taskId },
                                    { "task-name", "Install Policy" },
                                    { "status", done ? "succeeded" : "in progress" },
                                    { "progress-percentage", done ? 100 : 60 }
                                }
                            }
                        }
                    });
                    return;
                }
            }

            if (command == "discard")
            {
                WriteJson(ctx.Response, 200, new Dictionary<string, object>
                {
                    { "message", "OK" },
                    { "number-of-discarded-changes", 1 }
                });
                return;
            }

            if (command == "logout")
            {
                WriteJson(ctx.Response, 200, new Dictionary<string, object>
                {
                    { "message", "OK" }
                });
                return;
            }

            if (command == "show-groups")
            {
                WriteJson(ctx.Response, 200, new Dictionary<string, object>
                {
                    { "objects", new[] { new Dictionary<string, object> { { "name", "Block Group" } }, new Dictionary<string, object> { { "name", "SOC_Deny" } } } }
                });
                return;
            }

            if (command == "show-packages")
            {
                WriteJson(ctx.Response, 200, new Dictionary<string, object>
                {
                    { "packages", new[] { new Dictionary<string, object> { { "name", "GO_TEST" } }, new Dictionary<string, object> { { "name", "Standard" } } } }
                });
                return;
            }

            if (command == "show-gateways-and-servers")
            {
                WriteJson(ctx.Response, 200, new Dictionary<string, object>
                {
                    { "objects", new[] { new Dictionary<string, object> { { "name", "CP_GW" } }, new Dictionary<string, object> { { "name", "CP_GW_2" } } } }
                });
                return;
            }

            WriteJson(ctx.Response, 404, new Dictionary<string, object>
            {
                { "code", "unknown_command" },
                { "message", "Unknown command: " + command }
            });
        }

        private void WriteJson(HttpListenerResponse response, int statusCode, object payload)
        {
            byte[] bytes = Encoding.UTF8.GetBytes(_serializer.Serialize(payload));
            response.StatusCode = statusCode;
            response.ContentType = "application/json; charset=utf-8";
            response.ContentLength64 = bytes.Length;
            response.OutputStream.Write(bytes, 0, bytes.Length);
            response.OutputStream.Close();
        }

        public void Dispose()
        {
            _cts.Cancel();
            try
            {
                _listener.Stop();
                _listener.Close();
            }
            catch
            {
            }
            try
            {
                _loopTask.Wait(1000);
            }
            catch
            {
            }
        }
    }

    internal static class Program
    {
        private static int _passed;
        private static int _failed;

        private static int Main()
        {
            RunTest("IpInputParser: valid IPv4/IPv6, dedup, invalid tokens", TestIpParser);
            RunTest("IpInputParser: management address 172.17.0.12 is forbidden", TestForbiddenAddress);
            RunTest("Workflow: forbidden management address is rejected before login", TestForbiddenAddressRejected);
            RunTest("Workflow: remove address from group, publish and install policy", TestRemoveFromGroup);
            RunTest("Workflow: address already in group skips publish and install", TestAlreadyInGroupSkipsChanges);
            RunTest("Workflow: remove skips publish when address is not in group", TestRemoveMissingMemberSkipsChanges);
            RunTest("CheckpointApiClient.NormalizeBaseUrl", TestNormalizeBaseUrl);
            RunTest("ConfigStorage: DPAPI encryption and round-trip", TestConfigStorageDpapi);
            RunTest("Workflow E2E: login -> add-host -> publish -> show-task -> install-policy -> show-task -> logout", TestFullWorkflow);
            RunTest("Workflow: existing host fallback via set-host", TestExistingHostSetHostFallback);
            RunTest("Workflow: existing host under different name fallback via show-hosts + set-group", TestExistingHostDifferentNameFallback);
            RunTest("Workflow: pre-publish error triggers discard and guaranteed logout", TestErrorDiscardAndLogout);
            RunTest("Workflow: publish-only mode skips install-policy", TestPublishOnlyMode);
            RunTest("Workflow: LoadServerObjects loads groups, packages, gateways", TestLoadServerObjects);

            Console.WriteLine();
            Console.WriteLine(string.Format("Итог тестов: пройдено {0}, провалено {1}.", _passed, _failed));
            return _failed == 0 ? 0 : 1;
        }

        private static void RunTest(string name, Action action)
        {
            try
            {
                action();
                _passed++;
                Console.ForegroundColor = ConsoleColor.Green;
                Console.WriteLine("[PASS] " + name);
            }
            catch (Exception ex)
            {
                _failed++;
                Console.ForegroundColor = ConsoleColor.Red;
                Console.WriteLine("[FAIL] " + name + " -> " + ex.Message);
            }
            finally
            {
                Console.ResetColor();
            }
        }

        private static void Assert(bool condition, string message)
        {
            if (!condition)
            {
                throw new Exception("Assertion failed: " + message);
            }
        }

        private static void TestIpParser()
        {
            IpParseResult r = IpInputParser.Parse("47.97.10.196, 10.0.0.1;\n47.97.10.196\n2001:db8::1  not-an-ip  12345  999.1.1.1");
            Assert(r.ValidIps.Count == 3, "Expected 3 valid unique IPs, got " + r.ValidIps.Count);
            Assert(r.ValidIps[0] == "47.97.10.196", "First IP mismatch");
            Assert(r.ValidIps[1] == "10.0.0.1", "Second IP mismatch");
            Assert(r.ValidIps[2] == "2001:db8::1", "IPv6 mismatch");
            Assert(r.InvalidTokens.Count == 3, "Expected 3 invalid tokens, got " + r.InvalidTokens.Count);
        }

        private static void TestForbiddenAddress()
        {
            Assert(IpInputParser.ContainsForbiddenAddress("172.17.0.12"), "Exact management IP must be forbidden");
            Assert(IpInputParser.ContainsForbiddenAddress("172.17.0.012"), "Equivalent dotted form must be forbidden");
            Assert(!IpInputParser.ContainsForbiddenAddress("172.17.0.13"), "Neighbor IP must be allowed");
            Assert(!IpInputParser.ContainsForbiddenAddress("172.17.0.1"), "Incomplete prefix must not match");
        }

        private static void TestForbiddenAddressRejected()
        {
            var req = new BlockWorkflowRequest
            {
                Config = CreateMockConfig("https://172.17.0.12"),
                IpAddresses = new List<string> { "172.17.0.12" }
            };
            List<string> errors = BlockWorkflowService.ValidateRequest(req);
            Assert(errors.Count > 0, "Forbidden address must fail validation");
        }

        private static void TestRemoveFromGroup()
        {
            using (var server = new MockCheckpointServer())
            {
                server.IncludeHostInSearch = true;
                server.HostIsInGroup = true;
                var service = new BlockWorkflowService();
                var req = new BlockWorkflowRequest
                {
                    Config = CreateMockConfig(server.BaseUrl),
                    Action = WorkflowAction.RemoveFromGroup,
                    IpAddresses = new List<string> { "47.97.10.196" }
                };

                BlockWorkflowResult result = service.ExecuteAsync(req, null, CancellationToken.None).GetAwaiter().GetResult();
                Assert(result.Success, "Expected remove workflow success");
                Assert(result.HostsRemoved == 1, "Expected 1 host removed");
                Assert(!server.CallLog.Contains("add-host"), "add-host must not be called on remove");
                Assert(server.CallLog.Contains("set-group"), "set-group must remove the member");
                Assert(server.CallLog.Contains("install-policy"), "install-policy must run after removal");
                Assert(server.CallLog[server.CallLog.Count - 1] == "logout", "Last call must be logout");

                Dictionary<string, object> groupPayload = server.LastPayloads["set-group"];
                var members = groupPayload["members"] as Dictionary<string, object>;
                Assert(members != null && members.ContainsKey("remove"), "set-group must send members.remove");
            }
        }

        private static void TestAlreadyInGroupSkipsChanges()
        {
            using (var server = new MockCheckpointServer())
            {
                server.IncludeHostInSearch = true;
                server.HostIsInGroup = true;
                var service = new BlockWorkflowService();
                var req = new BlockWorkflowRequest
                {
                    Config = CreateMockConfig(server.BaseUrl),
                    IpAddresses = new List<string> { "47.97.10.196" }
                };

                BlockWorkflowResult result = service.ExecuteAsync(req, null, CancellationToken.None).GetAwaiter().GetResult();
                Assert(result.Success && result.NoChanges, "Expected no-change result");
                Assert(result.HostsCreated == 0 && result.HostsUpdated == 0, "Host must not be created or updated");
                Assert(!server.CallLog.Contains("add-host"), "add-host must not run when the address is already in the group");
                Assert(!server.CallLog.Contains("publish"), "publish must not run without changes");
                Assert(!server.CallLog.Contains("install-policy"), "install-policy must not run without changes");
                Assert(server.CallLog[server.CallLog.Count - 1] == "logout", "Last call must be logout");
            }
        }

        private static void TestRemoveMissingMemberSkipsChanges()
        {
            using (var server = new MockCheckpointServer())
            {
                var service = new BlockWorkflowService();
                var req = new BlockWorkflowRequest
                {
                    Config = CreateMockConfig(server.BaseUrl),
                    Action = WorkflowAction.RemoveFromGroup,
                    IpAddresses = new List<string> { "47.97.10.196" }
                };

                BlockWorkflowResult result = service.ExecuteAsync(req, null, CancellationToken.None).GetAwaiter().GetResult();
                Assert(result.Success && result.NoChanges, "Expected no-change result");
                Assert(result.HostsRemoved == 0, "Nothing should be removed");
                Assert(!server.CallLog.Contains("set-group"), "set-group must not run when the address is absent");
                Assert(!server.CallLog.Contains("publish"), "publish must not run without changes");
                Assert(server.CallLog[server.CallLog.Count - 1] == "logout", "Last call must be logout");
            }
        }

        private static void TestNormalizeBaseUrl()
        {
            Assert(CheckpointApiClient.NormalizeBaseUrl("1.1.1.1") == "https://1.1.1.1/web_api", "Bare IP failed");
            Assert(CheckpointApiClient.NormalizeBaseUrl("https://1.1.1.1:4434/") == "https://1.1.1.1:4434/web_api", "Custom port failed");
            Assert(CheckpointApiClient.NormalizeBaseUrl("https://1.1.1.1/web_api/") == "https://1.1.1.1/web_api", "Already has web_api failed");
        }

        private static void TestConfigStorageDpapi()
        {
            string tempFile = Path.Combine(Path.GetTempPath(), "cp_test_cfg_" + Guid.NewGuid().ToString("N") + ".json");
            try
            {
                var storage = new ConfigStorage(tempFile);
                var cfg = new AppConfig
                {
                    ServerUrl = "https://10.20.30.40",
                    ApiKey = "SUPER_SECRET_API_KEY_12345",
                    Password = "SUPER_SECRET_PASSWORD",
                    GroupName = "Block Group",
                    PolicyPackage = "GO_TEST",
                    Targets = "CP_GW"
                };

                storage.Save(cfg);
                string rawFile = File.ReadAllText(tempFile, Encoding.UTF8);
                Assert(!rawFile.Contains("SUPER_SECRET_API_KEY_12345"), "API key must NOT be stored in plaintext!");
                Assert(!rawFile.Contains("SUPER_SECRET_PASSWORD"), "Password must NOT be stored in plaintext!");

                AppConfig loaded = storage.Load();
                Assert(loaded.ServerUrl == "https://10.20.30.40", "ServerUrl mismatch");
                Assert(loaded.ApiKey == "SUPER_SECRET_API_KEY_12345", "Decrypted ApiKey mismatch");
                Assert(loaded.Password == "SUPER_SECRET_PASSWORD", "Decrypted Password mismatch");
            }
            finally
            {
                if (File.Exists(tempFile))
                {
                    File.Delete(tempFile);
                }
            }
        }

        private static AppConfig CreateMockConfig(string baseUrl)
        {
            return new AppConfig
            {
                ServerUrl = baseUrl,
                AuthMode = AuthMode.ApiKey,
                ApiKey = "test-token-abc",
                IgnoreSslErrors = true,
                GroupName = "Block Group",
                InstallPolicy = true,
                PolicyPackage = "GO_TEST",
                Targets = "CP_GW",
                PolicyAccess = true,
                PolicyThreatPrevention = false,
                PolicyQos = false,
                TaskPollIntervalMs = 200,
                PublishTimeoutSeconds = 15,
                InstallPolicyTimeoutSeconds = 15
            };
        }

        private static void TestFullWorkflow()
        {
            using (var server = new MockCheckpointServer())
            {
                var service = new BlockWorkflowService();
                var req = new BlockWorkflowRequest
                {
                    Config = CreateMockConfig(server.BaseUrl),
                    IpAddresses = new List<string> { "47.97.10.196" }
                };

                BlockWorkflowResult result = service.ExecuteAsync(req, null, CancellationToken.None).GetAwaiter().GetResult();
                Assert(result.Success, "Expected workflow success");
                Assert(result.HostsCreated == 1, "Expected 1 host created");
                Assert(result.PublishTaskId == "publish-task-001", "Unexpected publish task id");
                Assert(result.InstallPolicyTaskId == "install-task-002", "Unexpected install task id");

                Assert(server.CallLog[0] == "login", "First call must be login");
                Assert(server.CallLog[1] == "show-hosts", "Membership check must run before add-host");
                Assert(server.CallLog[2] == "show-group", "Group membership must be checked via show-group");
                Assert(server.CallLog[3] == "add-host", "add-host must follow the membership check");
                Assert(server.CallLog[4] == "publish", "publish must follow add-host");
                Assert(server.CallLog.Contains("install-policy"), "install-policy was not called");
                Assert(server.CallLog[server.CallLog.Count - 1] == "logout", "Last call must be logout");

                Dictionary<string, object> policyPayload = server.LastPayloads["install-policy"];
                Assert(policyPayload["policy-package"].ToString() == "GO_TEST", "policy-package mismatch");
                Assert((bool)policyPayload["access"] == true, "access must be true");
                Assert((bool)policyPayload["threat-prevention"] == false, "threat-prevention must be false");
                Assert((bool)policyPayload["qos"] == false, "qos must be false");
            }
        }

        private static void TestExistingHostSetHostFallback()
        {
            using (var server = new MockCheckpointServer())
            {
                server.FailAddHostAsDuplicate = true;
                var service = new BlockWorkflowService();
                AppConfig cfg = CreateMockConfig(server.BaseUrl);
                cfg.InstallPolicy = false;

                var req = new BlockWorkflowRequest
                {
                    Config = cfg,
                    IpAddresses = new List<string> { "47.97.10.196" }
                };

                BlockWorkflowResult result = service.ExecuteAsync(req, null, CancellationToken.None).GetAwaiter().GetResult();
                Assert(result.Success, "Expected success via set-host fallback");
                Assert(result.HostsCreated == 0 && result.HostsUpdated == 1, "Expected 0 created, 1 updated");
                Assert(server.CallLog.Contains("set-host"), "set-host must be called");
                Assert(server.CallLog[server.CallLog.Count - 1] == "logout", "Last call must be logout");
            }
        }

        private static void TestExistingHostDifferentNameFallback()
        {
            using (var server = new MockCheckpointServer())
            {
                server.IncludeHostInSearch = true;
                server.FailAddHostAsDuplicate = true;
                server.FailSetHostNotFound = true;
                var service = new BlockWorkflowService();
                AppConfig cfg = CreateMockConfig(server.BaseUrl);
                cfg.InstallPolicy = false;

                var req = new BlockWorkflowRequest
                {
                    Config = cfg,
                    IpAddresses = new List<string> { "47.97.10.196" }
                };

                BlockWorkflowResult result = service.ExecuteAsync(req, null, CancellationToken.None).GetAwaiter().GetResult();
                Assert(result.Success, "Expected success via show-hosts + set-group fallback");
                Assert(server.CallLog.Contains("show-hosts"), "show-hosts must be called");
                Assert(server.CallLog.Contains("set-group"), "set-group must be called");
                Assert(server.CallLog[server.CallLog.Count - 1] == "logout", "Last call must be logout");
            }
        }

        private static void TestErrorDiscardAndLogout()
        {
            using (var server = new MockCheckpointServer())
            {
                server.FailOnSecondIp = "47.97.10.197";
                var service = new BlockWorkflowService();
                var req = new BlockWorkflowRequest
                {
                    Config = CreateMockConfig(server.BaseUrl),
                    IpAddresses = new List<string> { "47.97.10.196", "47.97.10.197" }
                };

                bool threw = false;
                try
                {
                    service.ExecuteAsync(req, null, CancellationToken.None).GetAwaiter().GetResult();
                }
                catch (CheckpointApiException)
                {
                    threw = true;
                }

                Assert(threw, "Expected CheckpointApiException on second IP");
                Assert(server.CallLog.Contains("discard"), "Expected automatic discard on pre-publish error");
                Assert(!server.CallLog.Contains("publish"), "Publish must NOT be called after add-host failure");
                Assert(server.CallLog[server.CallLog.Count - 1] == "logout", "Logout must ALWAYS be called");
            }
        }

        private static void TestPublishOnlyMode()
        {
            using (var server = new MockCheckpointServer())
            {
                var service = new BlockWorkflowService();
                AppConfig cfg = CreateMockConfig(server.BaseUrl);
                cfg.InstallPolicy = false;

                var req = new BlockWorkflowRequest
                {
                    Config = cfg,
                    IpAddresses = new List<string> { "47.97.10.196" }
                };

                BlockWorkflowResult result = service.ExecuteAsync(req, null, CancellationToken.None).GetAwaiter().GetResult();
                Assert(result.Success, "Expected success");
                Assert(!server.CallLog.Contains("install-policy"), "install-policy must not be called when InstallPolicy=false");
                Assert(server.CallLog[server.CallLog.Count - 1] == "logout", "Last call must be logout");
            }
        }

        private static void TestLoadServerObjects()
        {
            using (var server = new MockCheckpointServer())
            {
                var service = new BlockWorkflowService();
                ServerObjectsResult objs = service.LoadServerObjectsAsync(CreateMockConfig(server.BaseUrl), null, CancellationToken.None).GetAwaiter().GetResult();
                Assert(objs.Groups.Count == 2 && objs.Groups.Contains("Block Group"), "Groups load mismatch");
                Assert(objs.Packages.Count == 2 && objs.Packages.Contains("GO_TEST"), "Packages load mismatch");
                Assert(objs.Gateways.Count == 2 && objs.Gateways.Contains("CP_GW"), "Gateways load mismatch");
                Assert(server.CallLog[server.CallLog.Count - 1] == "logout", "Last call must be logout");
            }
        }
    }
}
