@echo off
setlocal
cd /d "%~dp0.."
if not exist tests\obj mkdir tests\obj
set REFS=/r:System.Windows.Forms.dll /r:System.Drawing.dll /r:Microsoft.CSharp.dll /r:System.Core.dll /r:System.ServiceProcess.dll /r:System.IO.Compression.dll /r:System.IO.Compression.FileSystem.dll
set SOURCES=src\AppIdentity.cs src\Autostart.cs src\SystemTools.cs src\AppSettings.cs src\FirewallHealth.cs src\CrashReportConsent.cs src\UsageConsent.cs src\AppLog.cs src\KeyValueFile.cs src\FirewallRequest.cs src\FirewallTrail.cs src\FirewallFailure.cs src\FirewallClient.cs src\FirewallWorker.cs src\FirewallGuard.cs src\FirewallSyncResult.cs src\NetworkClock.cs
"%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /nologo /codepage:65001 /target:exe /platform:x64 /nowarn:0649 /main:AgentVpnGuard.Tests /out:tests\obj\AgentVpnGuardTests.exe %REFS% %SOURCES% installer\common\*.cs installer\setup\*.cs tests\Tests.cs
if errorlevel 1 exit /b 1
tests\obj\AgentVpnGuardTests.exe
