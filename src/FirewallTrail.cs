using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace AgentVpnGuard
{
    internal static class FirewallTrail
    {
        public static string FilePath;

        public static string PathFor(string resultPath)
        {
            return Path.ChangeExtension(resultPath, ".steps");
        }

        public static void Step(string line)
        {
            AppLog.Trace("fw: " + line);
            if (FilePath == null) return;
            try
            {
                File.AppendAllText(FilePath, DateTime.Now.ToString("HH:mm:ss.fff") + " " + line + Environment.NewLine, new UTF8Encoding(false));
            }
            catch (IOException)
            {
            }
            catch (UnauthorizedAccessException)
            {
            }
        }

        public static List<string> Read(string path)
        {
            try
            {
                return File.Exists(path) ? new List<string>(File.ReadAllLines(path, Encoding.UTF8)) : new List<string>();
            }
            catch (IOException error)
            {
                return new List<string> { "steps not read: " + error.Message };
            }
            catch (UnauthorizedAccessException error)
            {
                return new List<string> { "steps not read: " + error.Message };
            }
        }
    }
}
