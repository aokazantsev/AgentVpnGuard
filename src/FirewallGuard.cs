using System;
using System.Collections.Generic;
using System.Reflection;
using System.Runtime.InteropServices;

namespace AgentVpnGuard
{
    internal static class FirewallGuard
    {
        private const int DirectionOut = 2;
        private const int ActionBlock = 0;
        private const int ProtocolAny = 256;
        private const int ProfilesAll = 0x7FFFFFFF;
        private const int ModifyStateGroupPolicyOverride = 1;
        private const int RemovePasses = 3;
        private const string AnyAddress = "*";
        private const string AllInterfaceTypes = "All";

        public static string RuleName(string executable)
        {
            return AppIdentity.Name + ": " + executable;
        }

        public static FirewallSyncResult Sync(FirewallRequest request)
        {
            var result = new FirewallSyncResult();
            FirewallTrail.Step("opening policy");
            dynamic policy = OpenPolicy();
            FirewallTrail.Step("reading rules");
            dynamic rules = policy.Rules;
            Dictionary<string, dynamic> existing = OwnRules(rules);
            FirewallTrail.Step("own rules " + existing.Count);

            List<string> interfaces = request.Interfaces;
            var desiredNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            foreach (string executable in request.Executables)
            {
                string name = RuleName(executable);
                desiredNames.Add(name);
                dynamic rule;
                bool isNew = !existing.TryGetValue(name, out rule);
                if (!isNew) FirewallTrail.Step("comparing rule for " + executable);
                if (!isNew && Matches(rule, executable, interfaces)) continue;
                FirewallTrail.Step((isNew ? "adding" : "repairing") + " rule for " + executable + ", interfaces " + interfaces.Count);
                try
                {
                    if (isNew) rule = NewRule(name);
                    Configure(rule, executable);
                    FirewallTrail.Step("interfaces " + FirewallFailure.Join(interfaces));
                    FirewallTrail.Step("absent now: " + FirewallFailure.AbsentNow(interfaces));
                    bool interfacesSet = TrySetInterfaces(rule, interfaces);
                    if (!interfacesSet)
                    {
                        result.Errors.Add("Windows не принял список адаптеров для " + executable);
                        FirewallTrail.Step("blocking all adapters for " + executable);
                        TrySetInterfaces(rule, new List<string>());
                    }
                    FirewallTrail.Step("enabling");
                    rule.Enabled = true;
                    if (isNew)
                    {
                        FirewallTrail.Step("rules.Add");
                        rules.Add(rule);
                        result.Added++;
                    }
                    else if (interfacesSet)
                    {
                        result.Repaired++;
                    }
                }
                catch (COMException error)
                {
                    result.Errors.Add(executable + ": " + error.Message);
                }
                catch (UnauthorizedAccessException error)
                {
                    result.Errors.Add(executable + ": " + error.Message);
                }
            }

            foreach (string name in existing.Keys)
            {
                if (desiredNames.Contains(name)) continue;
                FirewallTrail.Step("removing " + name);
                try
                {
                    rules.Remove(name);
                    result.Removed++;
                }
                catch (COMException error)
                {
                    result.Errors.Add("не удалось убрать устаревшее правило «" + name + "»: " + error.Message);
                }
            }
            result.AppliedInterfaces.AddRange(interfaces);
            FirewallTrail.Step("sync done, added " + result.Added + ", repaired " + result.Repaired + ", removed " + result.Removed + ", errors " + result.Errors.Count);
            return result;
        }

        public static FirewallSyncResult Verify(FirewallRequest request)
        {
            var result = new FirewallSyncResult();
            FirewallTrail.Step("opening policy");
            dynamic rules = OpenPolicy().Rules;
            foreach (string executable in request.Executables)
            {
                dynamic rule;
                FirewallTrail.Step("verifying rule for " + executable);
                try
                {
                    rule = rules.Item(RuleName(executable));
                }
                catch (COMException)
                {
                    result.Drift.Add("нет правила для " + executable);
                    continue;
                }
                catch (System.IO.FileNotFoundException)
                {
                    result.Drift.Add("нет правила для " + executable);
                    continue;
                }
                if (!Matches(rule, executable, request.AppliedInterfaces)) result.Drift.Add("правило для " + executable + " изменено");
            }
            return result;
        }

        public static void AddPolicyProblems(FirewallSyncResult result)
        {
            FirewallTrail.Step("reading policy state");
            object policy = OpenPolicy();
            Type type = policy.GetType();
            object state = type.InvokeMember("LocalPolicyModifyState", BindingFlags.GetProperty, null, policy, null);
            if (state is int && (int)state == ModifyStateGroupPolicyOverride)
            {
                result.PolicyProblems.Add("групповая политика игнорирует локальные правила брандмауэра");
            }
        }

        public static FirewallSyncResult RemoveAll()
        {
            var result = new FirewallSyncResult();
            for (int pass = 1; pass <= RemovePasses; pass++)
            {
                dynamic rules = OpenPolicy().Rules;
                Dictionary<string, dynamic> own = OwnRules(rules);
                FirewallTrail.Step("remove pass " + pass + ", own rules " + own.Count);
                if (own.Count == 0) return result;
                foreach (string name in own.Keys)
                {
                    try
                    {
                        rules.Remove(name);
                        result.Removed++;
                    }
                    catch (COMException error)
                    {
                        result.Errors.Add("не удалось убрать правило «" + name + "»: " + error.Message);
                        return result;
                    }
                }
            }
            int left = OwnRules(OpenPolicy().Rules).Count;
            if (left > 0) result.Errors.Add("в группе " + AppIdentity.FirewallGroup + " осталось правил: " + left);
            return result;
        }

        private static dynamic NewRule(string name)
        {
            FirewallTrail.Step("creating rule object");
            dynamic rule = Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FWRule", true));
            rule.Name = name;
            return rule;
        }

        private static void Configure(dynamic rule, string executable)
        {
            FirewallTrail.Step("description");
            rule.Description = "Claude выходит в сеть только через VPN. Создано " + AppIdentity.Name + ", не править вручную.";
            FirewallTrail.Step("application");
            rule.ApplicationName = executable;
            FirewallTrail.Step("protocol, direction, action");
            rule.Protocol = ProtocolAny;
            rule.RemoteAddresses = AnyAddress;
            rule.LocalAddresses = AnyAddress;
            rule.InterfaceTypes = AllInterfaceTypes;
            rule.Direction = DirectionOut;
            rule.Action = ActionBlock;
            FirewallTrail.Step("profiles");
            rule.Profiles = ProfilesAll;
            FirewallTrail.Step("grouping");
            rule.Grouping = AppIdentity.FirewallGroup;
        }

        private static dynamic OpenPolicy()
        {
            return Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FwPolicy2", true));
        }

        private static Dictionary<string, dynamic> OwnRules(dynamic rules)
        {
            var own = new Dictionary<string, dynamic>(StringComparer.OrdinalIgnoreCase);
            foreach (dynamic rule in rules)
            {
                string grouping = rule.Grouping;
                if (!string.Equals(grouping, AppIdentity.FirewallGroup, StringComparison.Ordinal)) continue;
                own[(string)rule.Name] = rule;
            }
            return own;
        }

        private static bool Matches(dynamic rule, string executable, List<string> interfaces)
        {
            try
            {
                string application = rule.ApplicationName;
                string remoteAddresses = rule.RemoteAddresses;
                string localAddresses = rule.LocalAddresses;
                string interfaceTypes = rule.InterfaceTypes;
                return (bool)rule.Enabled
                    && remoteAddresses == AnyAddress
                    && localAddresses == AnyAddress
                    && interfaceTypes == AllInterfaceTypes
                    && (int)rule.Action == ActionBlock
                    && (int)rule.Direction == DirectionOut
                    && (int)rule.Protocol == ProtocolAny
                    && ((int)rule.Profiles & ProfilesAll) == ProfilesAll
                    && string.Equals(application, executable, StringComparison.OrdinalIgnoreCase)
                    && SameInterfaces(rule, interfaces);
            }
            catch (COMException)
            {
                return false;
            }
        }

        private static bool SameInterfaces(dynamic rule, List<string> expected)
        {
            FirewallTrail.Step("reading rule interfaces");
            object actual = rule.Interfaces;
            var actualNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var array = actual as Array;
            if (array != null)
            {
                foreach (object item in array)
                {
                    if (item != null) actualNames.Add(item.ToString());
                }
            }
            FirewallTrail.Step("rule interfaces " + FirewallFailure.Join(new List<string>(actualNames)));
            return actualNames.SetEquals(expected);
        }

        private static bool TrySetInterfaces(dynamic rule, List<string> names)
        {
            try
            {
                object[] values = new object[names.Count];
                for (int i = 0; i < names.Count; i++) values[i] = names[i];
                rule.Interfaces = values;
                return true;
            }
            catch (COMException)
            {
                return false;
            }
            catch (ArgumentException)
            {
                return false;
            }
        }
    }
}
