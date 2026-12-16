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

        private static bool TryParseStrictIp(string token, out IPAddress address)
        {
            address = null;
            if (string.IsNullOrWhiteSpace(token))
            {
                return false;
            }

            IPAddress candidate;
            if (!IPAddress.TryParse(token, out candidate))
            {
                return false;
            }

            // For IPv4, enforce dotted-quad notation (reject integers like "12345" or "1.2")
            if (candidate.AddressFamily == AddressFamily.InterNetwork)
            {
                string[] octets = token.Split('.');
                if (octets.Length != 4)
                {
                    return false;
                }
                for (int i = 0; i < 4; i++)
                {
                    byte b;
                    if (!byte.TryParse(octets[i], out b))
                    {
                        return false;
                    }
                }
            }

            address = candidate;
            return true;
        }
    }
}
