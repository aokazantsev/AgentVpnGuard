using System;
using System.Collections.Generic;
using System.Globalization;
using System.Net.NetworkInformation;

namespace AgentVpnGuard
{
    internal static class FirewallFailure
    {
        private const int StepsShown = 40;
        private const string Prefix = "fw failure: ";

        public static List<string> Describe(FirewallRequest request, string reason, int processId, DateTime startedUtc, TimeSpan ran,
            DateTime changedBeforeStartUtc, DateTime lastChangedUtc, DateTime vpnLostUtc, List<string> present, List<string> steps)
        {
            var lines = new List<string>();
            lines.Add(Prefix + reason);
            lines.Add(Prefix + "mode=" + request.Mode + ", pid=" + processId + " (0x" + processId.ToString("x", CultureInfo.InvariantCulture) + "), ran "
                + Seconds(ran) + ", network changed " + Moment(changedBeforeStartUtc, startedUtc)
                + (lastChangedUtc == changedBeforeStartUtc ? "" : " and again " + Moment(lastChangedUtc, startedUtc))
                + ", VPN lost " + Moment(vpnLostUtc, startedUtc));
            lines.Add(Prefix + "interfaces requested: " + Join(request.Interfaces));
            lines.Add(Prefix + "interfaces applied before: " + Join(request.AppliedInterfaces));
            lines.Add(Prefix + "adapters now: " + Join(present));
            lines.Add(Prefix + "requested but gone: " + Join(Missing(request.Interfaces, present))
                + "; applied before but gone: " + Join(Missing(request.AppliedInterfaces, present))
                + "; present but not requested: " + Join(Missing(present, request.Interfaces)));
            int skipped = Math.Max(0, steps.Count - StepsShown);
            lines.Add(Prefix + "steps: " + steps.Count + (skipped > 0 ? ", last " + StepsShown : ""));
            for (int i = skipped; i < steps.Count; i++) lines.Add(Prefix + "  " + steps[i]);
            return lines;
        }

        public static List<string> PresentAdapters()
        {
            var names = new List<string>();
            foreach (NetworkInterface networkInterface in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (networkInterface.NetworkInterfaceType != NetworkInterfaceType.Loopback) names.Add(networkInterface.Name);
            }
            return names;
        }

        public static string AbsentNow(List<string> names)
        {
            try
            {
                return Join(Missing(names, PresentAdapters()));
            }
            catch (NetworkInformationException error)
            {
                return "unknown, " + error.Message;
            }
        }

        public static List<string> Missing(List<string> names, List<string> present)
        {
            return names.FindAll(name => !present.Exists(other => string.Equals(other, name, StringComparison.OrdinalIgnoreCase)));
        }

        public static string Join(List<string> names)
        {
            return names.Count == 0 ? "-" : string.Join(" | ", names.ToArray());
        }

        public static string Seconds(TimeSpan span)
        {
            return span.TotalSeconds.ToString("0.0", CultureInfo.InvariantCulture) + " s";
        }

        private static string Moment(DateTime momentUtc, DateTime startedUtc)
        {
            if (momentUtc == DateTime.MinValue) return "never";
            TimeSpan before = startedUtc - momentUtc;
            return before < TimeSpan.Zero ? Seconds(before.Negate()) + " after start" : Seconds(before) + " before start";
        }
    }
}
