using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Threading;
using System.Windows.Forms;

namespace AgentVpnGuard
{
    internal static class FirewallClient
    {
        private const int TimeoutMs = 60 * 1000;
        private static readonly TimeSpan StaleAge = TimeSpan.FromHours(1);
        private static DateTime? lastFailureUtc;

        public static void RemoveStaleFiles()
        {
            try
            {
                if (!Directory.Exists(AppIdentity.DataDirectory)) return;
                DateTime limit = DateTime.UtcNow - StaleAge;
                foreach (string pattern in new[] { "fw-*.request", "fw-*.result", "fw-*.steps" })
                {
                    foreach (string path in Directory.GetFiles(AppIdentity.DataDirectory, pattern))
                    {
                        if (File.GetLastWriteTimeUtc(path) < limit) TryDelete(path);
                    }
                }
            }
            catch (IOException)
            {
            }
            catch (UnauthorizedAccessException)
            {
            }
        }

        public static void RunAsync(FirewallRequest request, Action<FirewallSyncResult, string> done)
        {
            ThreadPool.QueueUserWorkItem(state =>
            {
                FirewallSyncResult result = null;
                string failure;
                try
                {
                    failure = Run(request, out result);
                }
                catch (Exception error)
                {
                    failure = "не удалось запустить проверку: " + error.Message;
                }
                done(result, failure);
            });
        }

        private static string Run(FirewallRequest request, out FirewallSyncResult result)
        {
            result = null;
            string id = Guid.NewGuid().ToString("N");
            string requestPath = Path.Combine(AppIdentity.DataDirectory, "fw-" + id + ".request");
            string resultPath = Path.Combine(AppIdentity.DataDirectory, "fw-" + id + ".result");
            string trailPath = FirewallTrail.PathFor(resultPath);
            try
            {
                Directory.CreateDirectory(AppIdentity.DataDirectory);
                request.Save(requestPath);
                var start = new ProcessStartInfo(Application.ExecutablePath,
                    FirewallWorker.Argument + " \"" + requestPath + "\" \"" + resultPath + "\"")
                {
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    WorkingDirectory = Path.GetDirectoryName(Application.ExecutablePath)
                };
                DateTime startedUtc = DateTime.UtcNow;
                DateTime changedUtc = NetworkClock.ChangedUtc;
                int processId;
                string failure = null;
                using (Process worker = Process.Start(start))
                {
                    processId = worker.Id;
                    if (!worker.WaitForExit(TimeoutMs))
                    {
                        TryKill(worker);
                        failure = "работа с брандмауэром зависла дольше " + TimeoutMs / 1000 + " с";
                    }
                    else if (worker.ExitCode != FirewallWorker.Succeeded)
                    {
                        failure = "работа с брандмауэром упала, код 0x" + worker.ExitCode.ToString("X8", CultureInfo.InvariantCulture);
                    }
                }
                if (failure == null && !File.Exists(resultPath)) failure = "работа с брандмауэром не вернула результат";
                if (failure == null) result = FirewallSyncResult.Load(resultPath);
                else LogFailure(request, failure, processId, startedUtc, changedUtc, trailPath);
                LogRecovery(request, failure);
                return failure;
            }
            catch (Exception error)
            {
                LogRecovery(request, error.Message);
                throw;
            }
            finally
            {
                TryDelete(requestPath);
                TryDelete(resultPath);
                TryDelete(trailPath);
            }
        }

        private static void LogFailure(FirewallRequest request, string failure, int processId, DateTime startedUtc, DateTime changedUtc, string trailPath)
        {
            try
            {
                List<string> lines = FirewallFailure.Describe(request, failure, processId, startedUtc, DateTime.UtcNow - startedUtc,
                    changedUtc, NetworkClock.ChangedUtc, NetworkClock.VpnLostUtc, FirewallFailure.PresentAdapters(), FirewallTrail.Read(trailPath));
                foreach (string line in lines) AppLog.Append(line);
            }
            catch (Exception error)
            {
                AppLog.Append("fw failure: details not collected: " + error.Message);
            }
        }

        private static void LogRecovery(FirewallRequest request, string failure)
        {
            if (lastFailureUtc.HasValue)
            {
                AppLog.Append("fw after failure: next " + request.Mode + (failure == null ? " succeeded " : " failed too ")
                    + FirewallFailure.Seconds(DateTime.UtcNow - lastFailureUtc.Value) + " later");
            }
            lastFailureUtc = failure == null ? (DateTime?)null : DateTime.UtcNow;
        }

        private static void TryKill(Process process)
        {
            try
            {
                process.Kill();
            }
            catch (InvalidOperationException)
            {
            }
            catch (Win32Exception)
            {
            }
        }

        private static void TryDelete(string path)
        {
            try
            {
                File.Delete(path);
            }
            catch (IOException)
            {
            }
            catch (UnauthorizedAccessException)
            {
            }
        }
    }
}
