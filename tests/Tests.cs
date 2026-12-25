using System;
using System.Collections.Generic;
using System.IO;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading;

namespace AgentVpnGuard
{
    internal static class Tests
    {
        private static int failures;
        private static int passed;
        private static string sandbox;
        private static string dataDirectory;
        private static string legacyDirectory;

        private static int Main(string[] args)
        {
            if (args.Length == 3 && args[0] == FirewallWorker.Argument) return FakeWorker(args[1], args[2]);
            sandbox = Path.Combine(Path.GetTempPath(), "AgentVpnGuardTests-" + Guid.NewGuid().ToString("N"));
            dataDirectory = Path.Combine(sandbox, "data");
            legacyDirectory = Path.Combine(sandbox, "legacy");
            Directory.CreateDirectory(sandbox);
            try
            {
                Redirect(typeof(AppIdentity), "DataDirectory", dataDirectory);
                Redirect(typeof(LegacyInstall), "DataDirectory", legacyDirectory);
                Redirect(typeof(SetupLog), "FilePath", Path.Combine(sandbox, "setup.log"));
                Redirect(typeof(SetupLog), "PreviousFilePath", Path.Combine(sandbox, "setup.old.log"));
                if (!IsSandboxed())
                {
                    Console.WriteLine("FAIL paths are not redirected to the temporary folder, nothing was run");
                    return 2;
                }
                RunAll();
            }
            finally
            {
                DeleteSandbox();
            }
            Console.WriteLine("passed " + passed + ", failed " + failures);
            return failures == 0 ? 0 : 1;
        }

        private static void Redirect(Type type, string field, string value)
        {
            type.GetField(field, BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic).SetValue(null, value);
        }

        [MethodImpl(MethodImplOptions.NoInlining)]
        private static bool IsSandboxed()
        {
            string[] paths =
            {
                AppIdentity.DataDirectory,
                AppSettings.FilePath,
                LegacyInstall.SettingsPath,
                AppLog.FilePath,
                Private(typeof(AppLog), "PreviousFilePath"),
                SetupLog.FilePath,
                SetupLog.PreviousFilePath,
                Private(typeof(CrashReportConsent), "FilePath"),
                Private(typeof(UsageConsent), "FilePath"),
                Private(typeof(UsageConsent), "CountersPath")
            };
            foreach (string path in paths)
            {
                if (!path.StartsWith(sandbox + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)) return false;
            }
            return true;
        }

        private static string Private(Type type, string field)
        {
            return (string)type.GetField(field, BindingFlags.Static | BindingFlags.NonPublic).GetValue(null);
        }

        [MethodImpl(MethodImplOptions.NoInlining)]
        private static void RunAll()
        {
            Action[] tests =
            {
                SettingsDefaults,
                SettingsLists,
                SettingsLines,
                SettingsFlags,
                SettingsProxiedUpgrade,
                SettingsBusyFile,
                SettingsForbiddenFile,
                SettingsSaveAndLoad,
                SettingsSaveFailures,
                SettingsAdapterMatch,
                SettingsCopyAndHosts,
                ProfileAdapterField,
                ProfileOptions,
                ProfileNewInstall,
                ProfileUpdateKeepsSettings,
                ProfileReset,
                ProfileFromLegacy,
                ProfileUnreadableSettings,
                ProfileFieldNotReadAtOpen,
                ProfileEmptyAdapterNote,
                ProfileWriteFailures,
                FirewallSteps,
                FirewallFailureDetails,
                FirewallWorkerFailureLog
            };
            foreach (Action test in tests)
            {
                try
                {
                    Clean();
                    test();
                }
                catch (Exception error)
                {
                    Check(false, test.Method.Name + " threw " + error.GetType().Name + ": " + error.Message);
                }
            }
        }

        private static void Clean()
        {
            DeleteTree(dataDirectory);
            DeleteTree(legacyDirectory);
        }

        private static void DeleteSandbox()
        {
            try
            {
                DeleteTree(sandbox);
            }
            catch (IOException error)
            {
                Console.WriteLine("temporary folder left: " + sandbox + ", " + error.Message);
            }
            catch (UnauthorizedAccessException error)
            {
                Console.WriteLine("temporary folder left: " + sandbox + ", " + error.Message);
            }
        }

        private static void DeleteTree(string directory)
        {
            if (!Directory.Exists(directory)) return;
            foreach (string file in Directory.GetFiles(directory, "*", SearchOption.AllDirectories)) File.SetAttributes(file, FileAttributes.Normal);
            Directory.Delete(directory, true);
        }

        private static void Check(bool condition, string name)
        {
            if (condition) passed++;
            else
            {
                failures++;
                Console.WriteLine("FAIL " + name);
            }
        }

        private static void Same(IEnumerable<string> actual, string expected, string name)
        {
            string joined = string.Join(",", new List<string>(actual).ToArray());
            Check(joined == expected, name + ": got [" + joined + "]");
        }

        private static void Write(string path, params string[] lines)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path));
            File.WriteAllLines(path, lines, new UTF8Encoding(false));
        }

        private static void WriteSettings(params string[] lines)
        {
            Write(AppSettings.FilePath, lines);
        }

        private static void WriteLegacy(params string[] lines)
        {
            Write(LegacyInstall.SettingsPath, lines);
        }

        private static string ConsentPath
        {
            get { return Path.Combine(dataDirectory, "crash-reports-consent.txt"); }
        }

        private static string UsagePath
        {
            get { return Path.Combine(dataDirectory, "usage-statistics.txt"); }
        }

        private static FileStream Lock(string path, FileShare share)
        {
            return new FileStream(path, FileMode.Open, FileAccess.Read, share);
        }

        private const string DefaultPinned = "api.anthropic.com,a-api.anthropic.com,claude.ai,api.claude.ai,claude.com,platform.claude.com,"
            + "bridge.claudeusercontent.com,console.anthropic.com,statsig.anthropic.com,mcp-proxy.anthropic.com,downloads.claude.ai";
        private const string DefaultCritical = "api.anthropic.com,claude.ai";
        private const string DefaultProxied = "hcaptcha.com,js.hcaptcha.com,api.hcaptcha.com,newassets.hcaptcha.com,imgs.hcaptcha.com,api.statsigcdn.com";

        private static void CheckDefaults(AppSettings settings, string name)
        {
            Same(settings.PinnedHosts, DefaultPinned, name + ": pinned");
            Same(settings.CriticalHosts, DefaultCritical, name + ": critical");
            Same(settings.ProxiedHosts, DefaultProxied, name + ": proxied");
            Same(settings.ExtraExecutables, "", name + ": extra");
            Check(settings.Notifications, name + ": notifications on");
            Check(settings.ProtectionEnabled, name + ": protection on");
        }

        private static void SettingsDefaults()
        {
            Check(!AppSettings.FileExists, "no file: FileExists is false");
            AppSettings settings = AppSettings.Load();
            Check(settings.ReadError == null, "no file: no read error");
            Check(!settings.HasVpnAdapters, "no file: no adapters");
            CheckDefaults(settings, "no file");
            Check(!File.Exists(AppSettings.FilePath), "no file: reading does not create it");
            WriteSettings("vpnAdapters=Cisco");
            Check(AppSettings.FileExists, "FileExists is true");
            settings = AppSettings.Load();
            Check(settings.HasVpnAdapters, "only adapters saved: adapters read");
            CheckDefaults(settings, "missing keys");
        }

        private static void SettingsLists()
        {
            Same(AppSettings.ParseList("  a | b ||  | a |c "), "a,b,c", "list: spaces, empty items, repeats");
            Same(AppSettings.ParseList("a\r\nb\nc"), "a,b,c", "list: line breaks separate items");
            Same(AppSettings.ParseList(""), "", "list: empty string");
            Same(AppSettings.ParseList("Fortinet PPPoP"), "Fortinet PPPoP", "list: space inside an item stays");
            WriteSettings("vpnAdapters= A | B |", "pinnedHosts=one|two", "criticalHosts=one", "extraExecutables=C:\\x.exe|C:\\y=z.exe");
            AppSettings settings = AppSettings.Load();
            Same(settings.VpnAdapters, "A,B", "file: adapters");
            Same(settings.PinnedHosts, "one,two", "file: pinned replaces defaults");
            Same(settings.CriticalHosts, "one", "file: critical");
            Same(settings.ExtraExecutables, "C:\\x.exe,C:\\y=z.exe", "file: value may contain =");
            WriteSettings("pinnedHosts=", "criticalHosts= ");
            settings = AppSettings.Load();
            Same(settings.PinnedHosts, "", "empty value is an empty list, not defaults");
            Same(settings.CriticalHosts, "", "blank value is an empty list");
        }

        private static void SettingsLines()
        {
            WriteSettings(
                "# vpnAdapters=Commented",
                "   #vpnAdapters=Indented",
                "vpnAdapters",
                "=nothing",
                "",
                "unknownKey=1",
                "  VPNADAPTERS  =  Cisco  ",
                "Notifications=0",
                "PROTECTIONENABLED=0");
            AppSettings settings = AppSettings.Load();
            Check(settings.ReadError == null, "junk lines: no read error");
            Same(settings.VpnAdapters, "Cisco", "key case and spaces");
            Check(!settings.Notifications, "key case: notifications");
            Check(!settings.ProtectionEnabled, "key case: protection");
            WriteSettings("vpnAdapters=Cisco", "#vpnAdapters=Commented", "   #vpnAdapters=Indented", "vpnAdapters");
            Same(AppSettings.Load().VpnAdapters, "Cisco", "comments and lines without = change nothing");
            WriteSettings("vpnAdapters=first", "vpnAdapters=second");
            Same(AppSettings.Load().VpnAdapters, "second", "repeated key: the last one wins");
            Directory.CreateDirectory(dataDirectory);
            File.WriteAllText(AppSettings.FilePath, "vpnAdapters=Bom\r\n", new UTF8Encoding(true));
            Same(AppSettings.Load().VpnAdapters, "Bom", "file with BOM");
        }

        private static void SettingsFlags()
        {
            WriteSettings("notifications=0", "protectionEnabled=1");
            AppSettings settings = AppSettings.Load();
            Check(!settings.Notifications, "notifications=0 is off");
            Check(settings.ProtectionEnabled, "protectionEnabled=1 is on");
            WriteSettings("notifications=1", "protectionEnabled= 0 ");
            settings = AppSettings.Load();
            Check(settings.Notifications, "notifications=1 is on");
            Check(!settings.ProtectionEnabled, "protectionEnabled=0 with spaces is off");
            WriteSettings("notifications=", "protectionEnabled=no");
            settings = AppSettings.Load();
            Check(settings.Notifications && settings.ProtectionEnabled, "anything but 0 is on");
        }

        private static void SettingsProxiedUpgrade()
        {
            WriteSettings("proxiedHosts=challenges.cloudflare.com");
            Same(AppSettings.Load().ProxiedHosts, DefaultProxied, "first default list is upgraded");
            WriteSettings("proxiedHosts= Challenges.Cloudflare.COM |");
            Same(AppSettings.Load().ProxiedHosts, DefaultProxied, "upgrade ignores case");
            WriteSettings("proxiedHosts=challenges.cloudflare.com|mine.example.com");
            Same(AppSettings.Load().ProxiedHosts, "challenges.cloudflare.com,mine.example.com", "extended list is kept");
            WriteSettings("proxiedHosts=mine.example.com");
            Same(AppSettings.Load().ProxiedHosts, "mine.example.com", "own list is kept");
            WriteSettings("proxiedHosts=");
            Same(AppSettings.Load().ProxiedHosts, "", "cleared list stays cleared");
        }

        private static void SettingsBusyFile()
        {
            WriteSettings("vpnAdapters=Cisco", "protectionEnabled=0");
            using (Lock(AppSettings.FilePath, FileShare.None))
            {
                AppSettings settings = AppSettings.Load();
                Check(!string.IsNullOrEmpty(settings.ReadError), "busy file: ReadError, not silent defaults");
            }
            FileStream holder = Lock(AppSettings.FilePath, FileShare.None);
            var release = new Thread(() =>
            {
                Thread.Sleep(450);
                holder.Dispose();
            });
            release.Start();
            AppSettings afterRetry = AppSettings.Load();
            release.Join();
            Check(afterRetry.ReadError == null, "briefly busy file: read after retries");
            Same(afterRetry.VpnAdapters, "Cisco", "briefly busy file: values read");
        }

        private static void SettingsForbiddenFile()
        {
            WriteSettings("vpnAdapters=Cisco");
            var rule = new FileSystemAccessRule(WindowsIdentity.GetCurrent().User, FileSystemRights.ReadData, AccessControlType.Deny);
            FileSecurity security = File.GetAccessControl(AppSettings.FilePath);
            security.AddAccessRule(rule);
            File.SetAccessControl(AppSettings.FilePath, security);
            try
            {
                Check(!string.IsNullOrEmpty(AppSettings.Load().ReadError), "forbidden file: ReadError");
            }
            finally
            {
                security.RemoveAccessRule(rule);
                File.SetAccessControl(AppSettings.FilePath, security);
            }
        }

        private static AppSettings Custom()
        {
            return new AppSettings
            {
                VpnAdapters = new List<string> { "Cisco", "Адаптер Fortinet" },
                PinnedHosts = new List<string> { "p1", "p2" },
                CriticalHosts = new List<string> { "c1" },
                ProxiedHosts = new List<string> { "x1", "x2" },
                ExtraExecutables = new List<string> { "C:\\Папка\\a b.exe" },
                Notifications = false,
                ProtectionEnabled = false
            };
        }

        private static void CheckCustom(AppSettings settings, string name)
        {
            Same(settings.VpnAdapters, "Cisco,Адаптер Fortinet", name + ": adapters");
            Same(settings.PinnedHosts, "p1,p2", name + ": pinned");
            Same(settings.CriticalHosts, "c1", name + ": critical");
            Same(settings.ProxiedHosts, "x1,x2", name + ": proxied");
            Same(settings.ExtraExecutables, "C:\\Папка\\a b.exe", name + ": extra");
            Check(!settings.Notifications, name + ": notifications");
            Check(!settings.ProtectionEnabled, name + ": protection");
        }

        private static void SettingsSaveAndLoad()
        {
            Check(Custom().Save() == null, "first save succeeds and creates the folder");
            CheckCustom(AppSettings.Load(), "first save");
            Check(!File.Exists(AppSettings.FilePath + ".tmp"), "first save: no temporary file left");
            Check(File.ReadAllBytes(AppSettings.FilePath)[0] == (byte)'v', "saved without BOM");
            var defaults = new AppSettings();
            Check(defaults.Save() == null, "save over an existing file succeeds");
            AppSettings read = AppSettings.Load();
            Check(!read.HasVpnAdapters, "overwrite: adapters cleared");
            CheckDefaults(read, "overwrite");
            Check(Custom().Save() == null, "second overwrite succeeds");
            CheckCustom(AppSettings.Load(), "second overwrite");
            Check(!File.Exists(AppSettings.FilePath + ".tmp"), "overwrite: no temporary file left");
        }

        private static void CheckSaveFails(string name)
        {
            byte[] before = File.ReadAllBytes(AppSettings.FilePath);
            string problem = new AppSettings().Save();
            Check(!string.IsNullOrEmpty(problem), name + ": the reason is returned");
            Check(Convert.ToBase64String(File.ReadAllBytes(AppSettings.FilePath)) == Convert.ToBase64String(before), name + ": old file intact");
        }

        private static void SettingsSaveFailures()
        {
            Custom().Save();
            string temporary = AppSettings.FilePath + ".tmp";
            using (Lock(AppSettings.FilePath, FileShare.Read))
            {
                CheckSaveFails("file held");
                Check(!File.Exists(temporary), "file held: temporary removed");
            }
            File.WriteAllText(temporary, "old");
            using (Lock(temporary, FileShare.None))
            {
                CheckSaveFails("temporary held");
            }
            File.Delete(temporary);
            File.SetAttributes(AppSettings.FilePath, FileAttributes.ReadOnly);
            CheckSaveFails("read-only file");
            Check(!File.Exists(temporary), "read-only file: temporary removed");
            Clean();
            Directory.CreateDirectory(AppSettings.FilePath);
            Check(!string.IsNullOrEmpty(new AppSettings().Save()), "folder in place of the file: the reason is returned");
        }

        private static void SettingsAdapterMatch()
        {
            var settings = new AppSettings();
            Check(!settings.IsVpnAdapter("Fortinet SSL VPN"), "no adapters: nothing matches");
            settings.VpnAdapters = new List<string> { "Forti", "cisco" };
            Check(settings.IsVpnAdapter("Fortinet SSL VPN Virtual Ethernet Adapter"), "part of the name");
            Check(settings.IsVpnAdapter("CISCO AnyConnect"), "case is ignored, second item");
            Check(!settings.IsVpnAdapter("Intel(R) Wi-Fi 6"), "other adapter");
            Check(!settings.IsVpnAdapter(""), "empty description");
            Check(!settings.IsVpnAdapter(null), "null description");
        }

        private static void SettingsCopyAndHosts()
        {
            AppSettings original = Custom();
            original.ReadError = "x";
            AppSettings copy = original.Copy();
            CheckCustom(copy, "copy");
            Check(copy.ReadError == null, "copy does not carry ReadError");
            copy.VpnAdapters.Add("new");
            copy.PinnedHosts.Add("new");
            copy.CriticalHosts.Add("new");
            copy.ProxiedHosts.Add("new");
            copy.ExtraExecutables.Add("new");
            CheckCustom(original, "copy is independent");
            Same(original.HostsFileHosts(), "p1,p2,x1,x2", "hosts file: pinned and proxied");
            Same(original.PinnedHosts, "p1,p2", "HostsFileHosts does not change pinned");
        }

        private static SetupField Field()
        {
            List<SetupField> fields = SetupProfile.Fields();
            Check(fields.Count == 1 && fields[0].Key == "vpnAdapter", "one field: vpnAdapter");
            return fields[0];
        }

        private static void ProfileAdapterField()
        {
            SetupField field = Field();
            Check(field.Value == "Fortinet", "new install: Fortinet");
            WriteLegacy("vpnAdapters=Legacy VPN");
            Check(Field().Value == "Legacy VPN", "value from the ClaudeVpnGuard folder");
            WriteSettings("vpnAdapters=Cisco|Forti");
            Check(Field().Value == "Cisco|Forti", "saved value wins over legacy, several through |");
            WriteSettings("vpnAdapters=");
            Check(Field().Value == "Fortinet", "saved without adapters: Fortinet");
        }

        private static SetupOption Option(string key)
        {
            foreach (SetupOption option in SetupProfile.Options())
            {
                if (option.Key == key) return option;
            }
            throw new InvalidOperationException("no option " + key);
        }

        private static void CheckOptions(bool crashReports, bool usage, string name)
        {
            Check(!Option("resetSettings").Checked, name + ": reset unchecked");
            Check(Option("crashReports").Checked == crashReports, name + ": crash reports " + crashReports);
            Check(Option("usageStatistics").Checked == usage, name + ": usage " + usage);
        }

        private static void ProfileOptions()
        {
            var keys = new List<string>();
            foreach (SetupOption option in SetupProfile.Options())
            {
                keys.Add(option.Key);
                Check(option.Enabled, option.Key + " is enabled");
            }
            Same(keys, "resetSettings,crashReports,usageStatistics", "option keys");
            CheckOptions(false, true, "new install");
            Write(ConsentPath, "yes");
            CheckOptions(false, true, "no settings file: own consent file is not looked at");
            File.Delete(ConsentPath);
            WriteSettings("vpnAdapters=Cisco");
            CheckOptions(false, true, "update without consent, no usage file");
            Write(ConsentPath, "yes");
            Write(UsagePath, "off");
            CheckOptions(true, false, "update with consent, statistics off");
            Write(UsagePath, "on");
            CheckOptions(true, true, "update with statistics on");
            Clean();
            WriteLegacy("vpnAdapters=Cisco");
            CheckOptions(false, true, "from ClaudeVpnGuard without consent");
            Write(Path.Combine(legacyDirectory, "crash-reports-consent.txt"), "yes");
            CheckOptions(true, true, "from ClaudeVpnGuard with consent");
            WriteSettings("vpnAdapters=Cisco");
            CheckOptions(false, true, "own settings exist: legacy consent is ignored");
        }

        private static InstallRequest Request(string adapter, params string[] options)
        {
            var request = new InstallRequest();
            request.Values["vpnAdapter"] = adapter;
            foreach (string option in options) request.CheckedOptions.Add(option);
            return request;
        }

        private static List<string> Save(InstallRequest request)
        {
            var notes = new List<string>();
            SetupProfile.SaveChoices(request, notes);
            return notes;
        }

        private static void ProfileNewInstall()
        {
            Field();
            List<string> notes = Save(Request(" Cisco | Forti ", "crashReports", "usageStatistics"));
            Check(notes.Count == 0, "new install: no notes");
            AppSettings settings = AppSettings.Load();
            Same(settings.VpnAdapters, "Cisco,Forti", "new install: adapters from the field");
            CheckDefaults(settings, "new install");
            Check(File.Exists(ConsentPath), "new install: crash consent written");
            Check(File.ReadAllText(UsagePath) == "on", "new install: statistics on");
        }

        private static void ProfileUpdateKeepsSettings()
        {
            Custom().Save();
            Write(ConsentPath, "yes");
            Write(Path.Combine(dataDirectory, "usage-days.txt"), "counters");
            Field();
            Save(Request("Cisco|Адаптер Fortinet"));
            CheckCustom(AppSettings.Load(), "update");
            Check(!File.Exists(ConsentPath), "unchecked crash reports removes consent");
            Check(File.ReadAllText(UsagePath) == "off", "unchecked statistics writes off");
            Check(!File.Exists(Path.Combine(dataDirectory, "usage-days.txt")), "statistics off drops counters");
            Save(Request("Other"));
            Same(AppSettings.Load().VpnAdapters, "Other", "update: changed field is saved");
        }

        private static void ProfileReset()
        {
            Custom().Save();
            string journal = Path.Combine(dataDirectory, "events.txt");
            Write(journal, "event");
            Field();
            Save(Request("Forti", "resetSettings"));
            AppSettings settings = AppSettings.Load();
            Same(settings.VpnAdapters, "Forti", "reset: adapter from the field");
            CheckDefaults(settings, "reset");
            Check(File.Exists(journal), "reset keeps the journal");
        }

        private static void ProfileFromLegacy()
        {
            WriteLegacy("vpnAdapters=Legacy", "pinnedHosts=p1", "proxiedHosts=challenges.cloudflare.com", "notifications=0", "protectionEnabled=0");
            string before = File.ReadAllText(LegacyInstall.SettingsPath);
            Check(Field().Value == "Legacy", "legacy: field");
            Save(Request("Legacy"));
            AppSettings settings = AppSettings.Load();
            Check(File.Exists(AppSettings.FilePath), "legacy: settings written to the new folder");
            Same(settings.VpnAdapters, "Legacy", "legacy: adapters");
            Same(settings.PinnedHosts, "p1", "legacy: pinned");
            Same(settings.ProxiedHosts, DefaultProxied, "legacy: proxied upgraded");
            Check(!settings.Notifications && !settings.ProtectionEnabled, "legacy: flags");
            Check(File.ReadAllText(LegacyInstall.SettingsPath) == before, "legacy file is not changed");
        }

        private static void CheckRefused(InstallRequest request, string name, string mention)
        {
            try
            {
                Save(request);
                Check(false, name + ": installer refuses");
            }
            catch (InvalidOperationException error)
            {
                Check(error.Message.Contains(mention), name + ": message mentions " + mention + ", got " + error.Message);
            }
        }

        private static void ProfileUnreadableSettings()
        {
            Custom().Save();
            Field();
            string before = File.ReadAllText(AppSettings.FilePath);
            using (Lock(AppSettings.FilePath, FileShare.None))
            {
                CheckRefused(Request("Other", "crashReports", "usageStatistics"), "unreadable settings", "прочитать настройки");
            }
            Check(File.ReadAllText(AppSettings.FilePath) == before, "unreadable settings: file unchanged");
            Check(!File.Exists(ConsentPath) && !File.Exists(UsagePath), "unreadable settings: consents not written");
            Clean();
            WriteLegacy("vpnAdapters=Legacy");
            Field();
            using (Lock(LegacyInstall.SettingsPath, FileShare.None))
            {
                CheckRefused(Request("Other"), "unreadable legacy settings", "прочитать настройки");
            }
            Check(!File.Exists(AppSettings.FilePath), "unreadable legacy settings: nothing written");
        }

        private static void OpenWhileBusy()
        {
            using (Lock(AppSettings.FilePath, FileShare.None))
            {
                Check(Field().Value == "Fortinet", "busy at open: field shows the default");
            }
        }

        private static void ProfileFieldNotReadAtOpen()
        {
            Custom().Save();
            OpenWhileBusy();
            Save(Request("Fortinet"));
            CheckCustom(AppSettings.Load(), "not read at open, field untouched");
            OpenWhileBusy();
            Save(Request("Typed"));
            Same(AppSettings.Load().VpnAdapters, "Typed", "not read at open, field changed");
            Custom().Save();
            OpenWhileBusy();
            Save(Request("Fortinet", "resetSettings"));
            AppSettings settings = AppSettings.Load();
            Same(settings.VpnAdapters, "Cisco,Адаптер Fortinet", "not read at open, reset: saved adapter stays");
            CheckDefaults(settings, "not read at open, reset");
            WriteSettings("vpnAdapters=");
            OpenWhileBusy();
            Save(Request("Fortinet"));
            Same(AppSettings.Load().VpnAdapters, "Fortinet", "not read at open, nothing saved: field value");
            Custom().Save();
            Field();
            Save(Request("Fortinet"));
            Same(AppSettings.Load().VpnAdapters, "Fortinet", "read at open: Fortinet typed by the user is saved");
        }

        private static void ProfileEmptyAdapterNote()
        {
            Field();
            List<string> notes = Save(Request("  |  "));
            Check(notes.Count == 1 && notes[0].StartsWith("Адаптер VPN не указан"), "empty adapter: note");
            Check(!AppSettings.Load().HasVpnAdapters, "empty adapter: saved empty");
            Check(Save(Request("Forti")).Count == 0, "adapter given: no note");
        }

        private static void FirewallSteps()
        {
            string result = Path.Combine(dataDirectory, "fw-1.result");
            string path = FirewallTrail.PathFor(result);
            Check(path == Path.Combine(dataDirectory, "fw-1.steps"), "steps file next to the result");
            Check(FirewallTrail.Read(path).Count == 0, "no steps file: empty");
            Directory.CreateDirectory(dataDirectory);
            FirewallTrail.Step("before the worker sets a file");
            Check(!File.Exists(path), "no file set: nothing written");
            FirewallTrail.FilePath = path;
            try
            {
                FirewallTrail.Step("first");
                FirewallTrail.Step("interfaces Ethernet | Адаптер");
                List<string> steps = FirewallTrail.Read(path);
                Check(steps.Count == 2 && steps[0].EndsWith(" first") && steps[1].EndsWith(" interfaces Ethernet | Адаптер"), "steps are kept in order");
                using (Lock(path, FileShare.None))
                {
                    FirewallTrail.Step("busy");
                    Check(FirewallTrail.Read(path)[0].StartsWith("steps not read"), "busy steps file: reason instead of steps");
                }
                Check(FirewallTrail.Read(path).Count == 2, "a step that cannot be written is dropped silently");
            }
            finally
            {
                FirewallTrail.FilePath = null;
            }
        }

        private static void FirewallFailureDetails()
        {
            var request = new FirewallRequest();
            request.Interfaces.AddRange(new[] { "Ethernet", "Fortinet" });
            request.AppliedInterfaces.AddRange(new[] { "Ethernet", "Old" });
            var present = new List<string> { "ethernet", "Wi-Fi" };
            var started = new DateTime(2026, 12, 25, 8, 0, 10, DateTimeKind.Utc);
            var steps = new List<string> { "opening policy", "enabling" };
            string text = string.Join("\n", FirewallFailure.Describe(request, "reason text", 255, started, TimeSpan.FromSeconds(1.25),
                started.AddSeconds(-4), started.AddSeconds(-4), started.AddSeconds(0.5), present, steps).ToArray());
            Check(text.Contains("mode=sync, pid=255 (0xff), ran 1.3 s") || text.Contains("mode=sync, pid=255 (0xff), ran 1.2 s"), "mode, pid and duration: " + text);
            Check(text.Contains("network changed 4.0 s before start, VPN lost 0.5 s after start"), "moments: " + text);
            Check(text.Contains("interfaces requested: Ethernet | Fortinet"), "requested list");
            Check(text.Contains("interfaces applied before: Ethernet | Old"), "applied list");
            Check(text.Contains("adapters now: ethernet | Wi-Fi"), "present list");
            Check(text.Contains("requested but gone: Fortinet; applied before but gone: Old; present but not requested: Wi-Fi"), "differences: " + text);
            Check(text.EndsWith("fw failure: steps: 2\nfw failure:   opening policy\nfw failure:   enabling"), "steps: " + text);
            Check(text.StartsWith("fw failure: reason text\n"), "reason first: " + text);
            string again = FirewallFailure.Describe(request, "r", 1, started, TimeSpan.Zero,
                started.AddSeconds(-4), started.AddSeconds(2), DateTime.MinValue, present, steps)[1];
            Check(again.Contains("network changed 4.0 s before start and again 2.0 s after start"), "change during the run: " + again);
            request.VerifyOnly = true;
            var many = new List<string>();
            for (int i = 1; i <= 45; i++) many.Add("step" + i);
            List<string> lines = FirewallFailure.Describe(request, "r", 1, started, TimeSpan.Zero, DateTime.MinValue, DateTime.MinValue, DateTime.MinValue, present, many);
            Check(lines[1].Contains("mode=verify") && lines[1].Contains("network changed never, VPN lost never"), "verify mode, no moments");
            Check(lines.Exists(line => line.EndsWith("steps: 45, last 40")), "long trail is counted");
            Check(!lines.Exists(line => line.EndsWith(" step5")) && lines.Exists(line => line.EndsWith(" step6")) && lines[lines.Count - 1].EndsWith(" step45"), "only the last 40 steps");
            request.RemoveAll = true;
            Check(request.Mode == "remove all", "remove all mode");
            Check(FirewallFailure.Join(new List<string>()) == "-", "empty list is a dash");
            Check(FirewallFailure.AbsentNow(new List<string> { "No such adapter" }) == "No such adapter", "absent adapter is named");
            Check(FirewallFailure.AbsentNow(FirewallFailure.PresentAdapters()) == "-", "present adapters are not absent");
        }

        private static int FakeWorker(string requestPath, string resultPath)
        {
            FirewallRequest request = FirewallRequest.Load(requestPath);
            FirewallTrail.FilePath = FirewallTrail.PathFor(resultPath);
            FirewallTrail.Step("fake step of " + request.Executables[0]);
            if (request.Executables[0] == "crash") Environment.Exit(unchecked((int)0xC0000374));
            if (request.Executables[0] == "silent") return 0;
            new FirewallSyncResult().Save(resultPath);
            return 0;
        }

        private static string RunFake(string behavior)
        {
            var request = new FirewallRequest();
            request.Executables.Add(behavior);
            request.Interfaces.Add("No such adapter");
            string failure = null;
            using (var done = new ManualResetEvent(false))
            {
                FirewallClient.RunAsync(request, (result, problem) =>
                {
                    failure = problem;
                    done.Set();
                });
                Check(done.WaitOne(30000), behavior + " worker finished");
            }
            return failure;
        }

        private static string Log()
        {
            return File.Exists(AppLog.FilePath) ? File.ReadAllText(AppLog.FilePath) : "";
        }

        private static void FirewallWorkerFailureLog()
        {
            Check(RunFake("ok") == null, "successful worker: no failure");
            Check(Log() == "", "successful worker: nothing in the log: " + Log());
            string failure = RunFake("crash");
            Check(failure != null && failure.Contains("0xC0000374"), "crashed worker: code in the reason: " + failure);
            string log = Log();
            Check(log.Contains("fw failure: mode=sync, pid="), "crash: process id: " + log);
            Check(log.Contains("fw failure: " + failure), "crash: reason in the block");
            Check(log.Contains("requested but gone: No such adapter"), "crash: vanished adapter named");
            Check(log.Contains("fake step of crash"), "crash: steps of the dead process");
            Check(!log.Contains("fw after failure"), "first failure: no recovery line");
            Check(Directory.GetFiles(dataDirectory, "fw-*").Length == 0, "crash: request, result and steps removed");
            Check(RunFake("silent") != null, "worker without result is a failure");
            log = Log();
            Check(log.Contains("fake step of silent"), "no result: steps logged");
            Check(log.Contains("fw after failure: next sync failed too "), "second failure in a row: " + log);
            Check(RunFake("ok") == null, "recovery");
            Check(Log().Contains("fw after failure: next sync succeeded "), "recovery is logged");
            int length = Log().Length;
            Check(RunFake("ok") == null && Log().Length == length, "after recovery the log stays quiet");
            Check(Directory.GetFiles(dataDirectory, "fw-*").Length == 0, "no worker files left");
        }

        private static void ProfileWriteFailures()
        {
            Custom().Save();
            Field();
            File.SetAttributes(AppSettings.FilePath, FileAttributes.ReadOnly);
            CheckRefused(Request("Other", "crashReports", "usageStatistics"), "settings not writable", AppSettings.FilePath);
            Check(!File.Exists(ConsentPath) && !File.Exists(UsagePath), "settings not writable: consents not written");
            File.SetAttributes(AppSettings.FilePath, FileAttributes.Normal);
            Directory.CreateDirectory(ConsentPath);
            CheckRefused(Request("Other", "crashReports"), "crash consent not writable", "отчётах о сбоях");
            Directory.Delete(ConsentPath);
            Directory.CreateDirectory(UsagePath);
            CheckRefused(Request("Other", "usageStatistics"), "usage choice not writable", "статистике использования");
            Directory.Delete(UsagePath);
            Write(ConsentPath, "yes");
            using (Lock(ConsentPath, FileShare.Read))
            {
                CheckRefused(Request("Other"), "crash consent held", "отчётах о сбоях");
            }
            Write(UsagePath, "on");
            using (Lock(UsagePath, FileShare.Read))
            {
                CheckRefused(Request("Other"), "usage choice held", "статистике использования");
            }
        }
    }
}
