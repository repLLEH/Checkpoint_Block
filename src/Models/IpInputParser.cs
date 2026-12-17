using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;

namespace CheckpointBlocker.Models
{
    public class IpParseResult
    {
        public List<string> ValidIps { get; private set; }
        public List<string> InvalidTokens { get; private set; }

        public IpParseResult()
        {
            ValidIps = new List<string>();
            InvalidTokens = new List<string>();
        }
    }

    public static class IpInputParser
    {
        public static IpParseResult Parse(string rawInput)
        {
            var result = new IpParseResult();
            if (string.IsNullOrWhiteSpace(rawInput))
            {
                return result;
            }

            string[] tokens = rawInput.Split(
                new[] { '\r', '\n', ',', ';', ' ', '\t' },
                StringSplitOptions.RemoveEmptyEntries);

            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            for (int i = 0; i < tokens.Length; i++)
            {
                string token = tokens[i].Trim();
                if (string.IsNullOrEmpty(token))
                {
                    continue;
                }

                IPAddress parsed;
                if (TryParseStrictIp(token, out parsed))
                {
                    string normalized = parsed.ToString();
                    if (seen.Add(normalized))
                    {
                        result.ValidIps.Add(normalized);
                    }
                }
                else
                {
                    result.InvalidTokens.Add(token);
                }
            }

            return result;
        }

        public static bool ContainsForbiddenAddress(string rawInput)
        {
            return FindForbiddenAddress(rawInput) != null;
        }

        public static string FindForbiddenAddress(string rawInput)
        {
            IpParseResult parsed = Parse(rawInput);
            for (int i = 0; i < parsed.ValidIps.Count; i++)
            {
                if (IsListedForbiddenAddress(parsed.ValidIps[i]))
                {
                    return parsed.ValidIps[i];
                }
            }
            return null;
        }

        private static bool IsListedForbiddenAddress(string normalizedIp)
        {
            string[] forbidden = AppConfig.ForbiddenAddresses;
            if (forbidden == null)
            {
                return false;
            }

            for (int i = 0; i < forbidden.Length; i++)
            {
                IpParseResult listed = Parse(forbidden[i]);
                if (listed.ValidIps.Count == 1 &&
                    string.Equals(listed.ValidIps[0], normalizedIp, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
            return false;
        }

        private static bool TryParseStrictIp(string token, out IPAddress address)
        {
            address = null;
            if (string.IsNullOrWhiteSpace(token))
            {
                return false;
            }

            if (token.IndexOf(':') >= 0)
            {
                IPAddress ipv6;
                if (!IPAddress.TryParse(token, out ipv6) || ipv6.AddressFamily != AddressFamily.InterNetworkV6)
                {
                    return false;
                }
                address = ipv6;
                return true;
            }

            string[] octets = token.Split('.');
            if (octets.Length != 4)
            {
                return false;
            }

            var bytes = new byte[4];
            for (int i = 0; i < 4; i++)
            {
                if (octets[i].Length == 0 || octets[i].Length > 3)
                {
                    return false;
                }
                for (int c = 0; c < octets[i].Length; c++)
                {
                    if (octets[i][c] < '0' || octets[i][c] > '9')
                    {
                        return false;
                    }
                }
                byte b;
                if (!byte.TryParse(octets[i], out b))
                {
                    return false;
                }
                bytes[i] = b;
            }

            address = new IPAddress(bytes);
            return true;
        }
    }
}
