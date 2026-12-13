// SiliconForge Passive 8000 Hz Raw Input & Scheduler-Jitter Flight Recorder
// Anti-cheat-safe diagnostics: uses passive RIDEV_INPUTSINK | RIDEV_DEVNOTIFY on HWND_MESSAGE
// and CreateWaitableTimerEx(CREATE_WAITABLE_TIMER_HIGH_RESOLUTION) 10 ms watchdog.
// Strictly hook-free: installs zero global low-level input hooks or hotkey traps.
// Compiles cleanly with inbox .NET Framework 4.x csc.exe or PowerShell Add-Type.

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace SiliconForge.Diagnostics
{
    public static class MouseDiagCollector
    {
        private const int WM_DESTROY = 0x0002;
        private const int WM_CLOSE = 0x0010;
        private const int WM_INPUT_DEVICE_CHANGE = 0x00FE;
        private const int WM_INPUT = 0x00FF;

        private const int GIDC_ARRIVAL = 1;
        private const int GIDC_REMOVAL = 2;

        private const uint RID_INPUT = 0x10000003;
        private const uint RIDI_DEVICENAME = 0x20000007;

        private const uint RIDEV_INPUTSINK = 0x00000100;
        private const uint RIDEV_DEVNOTIFY = 0x00002000;

        private const uint RIM_TYPEMOUSE = 0;
        private const uint RIM_TYPEKEYBOARD = 1;

        private const ushort RI_MOUSE_LEFT_BUTTON_DOWN = 0x0001;
        private const ushort RI_MOUSE_LEFT_BUTTON_UP = 0x0002;
        private const ushort RI_MOUSE_RIGHT_BUTTON_DOWN = 0x0004;
        private const ushort RI_MOUSE_RIGHT_BUTTON_UP = 0x0008;
        private const ushort RI_MOUSE_MIDDLE_BUTTON_DOWN = 0x0010;
        private const ushort RI_MOUSE_MIDDLE_BUTTON_UP = 0x0020;

        private const uint CREATE_WAITABLE_TIMER_HIGH_RESOLUTION = 0x00000002;
        private const uint TIMER_ALL_ACCESS = 0x1F0003;

        private static readonly IntPtr HWND_MESSAGE = new IntPtr(-3);

        private delegate IntPtr WndProcDelegate(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);
        private delegate bool ConsoleCtrlDelegate(int ctrlType);

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WNDCLASSEX
        {
            public uint cbSize;
            public uint style;
            public WndProcDelegate lpfnWndProc;
            public int cbClsExtra;
            public int cbWndExtra;
            public IntPtr hInstance;
            public IntPtr hIcon;
            public IntPtr hCursor;
            public IntPtr hbrBackground;
            public string lpszMenuName;
            public string lpszClassName;
            public IntPtr hIconSm;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct MSG
        {
            public IntPtr hwnd;
            public uint message;
            public IntPtr wParam;
            public IntPtr lParam;
            public uint time;
            public int pt_x;
            public int pt_y;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct RAWINPUTDEVICE
        {
            public ushort usUsagePage;
            public ushort usUsage;
            public uint dwFlags;
            public IntPtr hwndTarget;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct RAWINPUTHEADER
        {
            public uint dwType;
            public uint dwSize;
            public IntPtr hDevice;
            public IntPtr wParam;
        }

        [StructLayout(LayoutKind.Explicit)]
        private struct RAWMOUSE
        {
            [FieldOffset(0)] public ushort usFlags;
            [FieldOffset(4)] public uint ulButtons;
            [FieldOffset(4)] public ushort usButtonFlags;
            [FieldOffset(6)] public ushort usButtonData;
            [FieldOffset(8)] public uint ulRawButtons;
            [FieldOffset(12)] public int lLastX;
            [FieldOffset(16)] public int lLastY;
            [FieldOffset(20)] public uint ulExtraInformation;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct RAWKEYBOARD
        {
            public ushort MakeCode;
            public ushort Flags;
            public ushort Reserved;
            public ushort VKey;
            public uint Message;
            public uint ExtraInformation;
        }

        [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern ushort RegisterClassEx(ref WNDCLASSEX lpwcx);

        [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern IntPtr CreateWindowEx(
            uint dwExStyle, string lpClassName, string lpWindowName, uint dwStyle,
            int x, int y, int nWidth, int nHeight, IntPtr hWndParent, IntPtr hMenu,
            IntPtr hInstance, IntPtr lpParam);

        [DllImport("user32.dll")]
        private static extern IntPtr DefWindowProc(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);

        [DllImport("user32.dll")]
        private static extern int GetMessage(out MSG lpMsg, IntPtr hWnd, uint wMsgFilterMin, uint wMsgFilterMax);

        [DllImport("user32.dll")]
        private static extern bool TranslateMessage(ref MSG lpMsg);

        [DllImport("user32.dll")]
        private static extern IntPtr DispatchMessage(ref MSG lpMsg);

        [DllImport("user32.dll")]
        private static extern bool PostMessage(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);

        [DllImport("user32.dll")]
        private static extern void PostQuitMessage(int nExitCode);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool RegisterRawInputDevices(RAWINPUTDEVICE[] pRawInputDevices, uint uiNumDevices, uint cbSize);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern uint GetRawInputData(IntPtr hRawInput, uint uiCommand, IntPtr pData, ref uint pcbSize, uint cbSizeHeader);

        [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern uint GetRawInputDeviceInfo(IntPtr hDevice, uint uiCommand, IntPtr pData, ref uint pcbSize);

        [DllImport("user32.dll")]
        private static extern IntPtr GetForegroundWindow();

        [DllImport("user32.dll")]
        private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern IntPtr GetModuleHandle(string lpModuleName);

        [DllImport("kernel32.dll")]
        private static extern bool QueryPerformanceCounter(out long lpPerformanceCount);

        [DllImport("kernel32.dll")]
        private static extern bool QueryPerformanceFrequency(out long lpFrequency);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern IntPtr CreateWaitableTimerEx(IntPtr lpTimerAttributes, string lpTimerName, uint dwFlags, uint dwDesiredAccess);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetWaitableTimer(IntPtr hTimer, ref long pDueTime, int lPeriod, IntPtr pfnCompletionRoutine, IntPtr lpArgToCompletionRoutine, bool fResume);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint WaitForSingleObject(IntPtr hHandle, uint dwMilliseconds);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr hObject);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetConsoleCtrlHandler(ConsoleCtrlDelegate handler, bool add);

        private sealed class AnomalyRecord
        {
            public string TimestampIso;
            public double RelSec;
            public string Kind;
            public string Detail;
        }

        private sealed class DeviceTracker
        {
            public IntPtr Handle;
            public string DevicePath;
            public string ShortId;
            public long PacketCount;
            public long LastQpc;
            public long WindowStartQpc;
            public int PacketsIn150Ms;
            public int ButtonsHeldMask;
            public double MinIntervalMs = double.MaxValue;
            public double WorstActiveGapMs;
        }

        private static readonly object SyncRoot = new object();
        private static readonly Dictionary<IntPtr, DeviceTracker> Devices = new Dictionary<IntPtr, DeviceTracker>();
        private static readonly Dictionary<IntPtr, string> NameCache = new Dictionary<IntPtr, string>();
        private static readonly List<AnomalyRecord> Anomalies = new List<AnomalyRecord>();

        private static long _qpcFreq;
        private static long _startQpc;
        private static DateTime _startUtc;
        private static IntPtr _hWnd = IntPtr.Zero;
        private static IntPtr _rawBuf = IntPtr.Zero;
        private static uint _rawBufSize;
        private static volatile bool _running = true;
        private static int _summaryWritten;

        private static long _totalMousePackets;
        private static long _totalKbPackets;
        private static long _currentBucketIdx = -1;
        private static int _currentBucketMousePkts;
        private static int _peakMouseHz;
        private static double _worstActiveMouseGapMs;
        private static int _gapsOver15Ms;
        private static int _gapsOver40Ms;
        private static int _gapsOver100Ms;
        private static double _worstTimerJitterMs;
        private static int _timerStallsOver40Ms;
        private static int _pnpArrivals;
        private static int _pnpRemovals;
        private static long _lastKbQpc;
        private static int _kbDuringGap;
        private static long _lastGapAnomalyQpc;
        private static volatile string _foregroundProc = "unknown";

        private static string _outDir;
        private static string _outputJsonPath;
        private static string _stopFilePath;
        private static int _durationSeconds;
        private static bool _quiet;

        private static WndProcDelegate _wndProcRef;
        private static ConsoleCtrlDelegate _ctrlHandlerRef;

        public static int Main(string[] args)
        {
            Console.OutputEncoding = Encoding.UTF8;
            _outDir = AppDomain.CurrentDomain.BaseDirectory;

            for (int i = 0; i < args.Length; i++)
            {
                string a = args[i].ToLowerInvariant();
                if (a == "--outdir" && i + 1 < args.Length) _outDir = args[++i];
                else if (a == "--output" && i + 1 < args.Length) _outputJsonPath = args[++i];
                else if (a == "--stopfile" && i + 1 < args.Length) _stopFilePath = args[++i];
                else if (a == "--duration" && i + 1 < args.Length) int.TryParse(args[++i], out _durationSeconds);
                else if (a == "--quiet") _quiet = true;
            }

            Directory.CreateDirectory(_outDir);
            if (string.IsNullOrEmpty(_outputJsonPath))
            {
                _outputJsonPath = Path.Combine(_outDir, "mouse_diag_summary.json");
            }

            QueryPerformanceFrequency(out _qpcFreq);
            QueryPerformanceCounter(out _startQpc);
            _startUtc = DateTime.UtcNow;

            try { Process.GetCurrentProcess().PriorityClass = ProcessPriorityClass.High; } catch { }

            _ctrlHandlerRef = OnConsoleCtrl;
            SetConsoleCtrlHandler(_ctrlHandlerRef, true);

            Thread timerWatchdog = new Thread(TimerWatchdogLoop)
            {
                IsBackground = true,
                Priority = ThreadPriority.Highest,
                Name = "SF_TimerWatchdog"
            };
            timerWatchdog.Start();

            Thread controllerLoop = new Thread(LifecycleAndForegroundLoop)
            {
                IsBackground = true,
                Name = "SF_LifecycleMonitor"
            };
            controllerLoop.Start();

            _wndProcRef = WndProc;
            string clsName = "SiliconForgeRawInputSink_" + Process.GetCurrentProcess().Id;
            WNDCLASSEX wc = new WNDCLASSEX
            {
                cbSize = (uint)Marshal.SizeOf(typeof(WNDCLASSEX)),
                lpfnWndProc = _wndProcRef,
                hInstance = GetModuleHandle(null),
                lpszClassName = clsName
            };

            if (RegisterClassEx(ref wc) == 0)
            {
                Console.Error.WriteLine("RegisterClassEx failed: " + Marshal.GetLastWin32Error());
                WriteSummaryOnce("register_class_failed");
                return 1;
            }

            _hWnd = CreateWindowEx(0, clsName, "SiliconForgePassiveSink", 0, 0, 0, 0, 0, HWND_MESSAGE, IntPtr.Zero, wc.hInstance, IntPtr.Zero);
            if (_hWnd == IntPtr.Zero)
            {
                Console.Error.WriteLine("CreateWindowEx(HWND_MESSAGE) failed: " + Marshal.GetLastWin32Error());
                WriteSummaryOnce("create_window_failed");
                return 1;
            }

            RAWINPUTDEVICE[] rids = new RAWINPUTDEVICE[2];
            rids[0] = new RAWINPUTDEVICE { usUsagePage = 0x01, usUsage = 0x02, dwFlags = RIDEV_INPUTSINK | RIDEV_DEVNOTIFY, hwndTarget = _hWnd };
            rids[1] = new RAWINPUTDEVICE { usUsagePage = 0x01, usUsage = 0x06, dwFlags = RIDEV_INPUTSINK | RIDEV_DEVNOTIFY, hwndTarget = _hWnd };

            if (!RegisterRawInputDevices(rids, (uint)rids.Length, (uint)Marshal.SizeOf(typeof(RAWINPUTDEVICE))))
            {
                Console.Error.WriteLine("RegisterRawInputDevices failed: " + Marshal.GetLastWin32Error());
                WriteSummaryOnce("register_rawinput_failed");
                return 2;
            }

            if (!_quiet)
            {
                Console.WriteLine("[SiliconForge] Passive RawInput (up to 8000 Hz, hook-free passive sink) + 10ms Timer Watchdog active.");
                Console.WriteLine("[SiliconForge] Output JSON: " + _outputJsonPath);
            }

            MSG msg;
            while (_running && GetMessage(out msg, IntPtr.Zero, 0, 0) > 0)
            {
                TranslateMessage(ref msg);
                DispatchMessage(ref msg);
            }

            _running = false;
            WriteSummaryOnce("clean_exit");
            if (_rawBuf != IntPtr.Zero)
            {
                Marshal.FreeHGlobal(_rawBuf);
                _rawBuf = IntPtr.Zero;
            }
            return 0;
        }

        private static bool OnConsoleCtrl(int ctrlType)
        {
            RequestShutdown("console_ctrl_" + ctrlType);
            return true;
        }

        private static void RequestShutdown(string reason)
        {
            _running = false;
            WriteSummaryOnce(reason);
            if (_hWnd != IntPtr.Zero)
            {
                PostMessage(_hWnd, WM_DESTROY, IntPtr.Zero, IntPtr.Zero);
            }
        }

        private static IntPtr WndProc(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam)
        {
            if (msg == WM_INPUT)
            {
                HandleRawInput(lParam);
                return IntPtr.Zero;
            }
            if (msg == WM_INPUT_DEVICE_CHANGE)
            {
                HandleDeviceChange((int)wParam, lParam);
                return IntPtr.Zero;
            }
            if (msg == WM_CLOSE || msg == WM_DESTROY)
            {
                WriteSummaryOnce("wm_destroy");
                PostQuitMessage(0);
                return IntPtr.Zero;
            }
            return DefWindowProc(hWnd, msg, wParam, lParam);
        }

        private static string ExtractShortVidPid(string path)
        {
            if (string.IsNullOrEmpty(path)) return "Unknown";
            string upper = path.ToUpperInvariant();
            int idx = upper.IndexOf("VID_");
            if (idx >= 0 && idx + 17 <= upper.Length)
            {
                return upper.Substring(idx, 17);
            }
            return path.Length > 36 ? path.Substring(0, 36) : path;
        }

        private static string ResolveDevicePath(IntPtr hDevice)
        {
            if (hDevice == IntPtr.Zero) return "Synthetic";
            string cached;
            if (NameCache.TryGetValue(hDevice, out cached)) return cached;

            uint size = 0;
            GetRawInputDeviceInfo(hDevice, RIDI_DEVICENAME, IntPtr.Zero, ref size);
            string resolved = "Handle_0x" + hDevice.ToString("X");
            if (size > 0 && size < 2048)
            {
                IntPtr buf = Marshal.AllocHGlobal((int)(size * 2));
                try
                {
                    if (GetRawInputDeviceInfo(hDevice, RIDI_DEVICENAME, buf, ref size) != unchecked((uint)-1))
                    {
                        resolved = Marshal.PtrToStringUni(buf) ?? resolved;
                    }
                }
                finally
                {
                    Marshal.FreeHGlobal(buf);
                }
            }
            NameCache[hDevice] = resolved;
            return resolved;
        }

        private static void HandleRawInput(IntPtr hRawInput)
        {
            uint size = 0;
            uint hdrSize = (uint)Marshal.SizeOf(typeof(RAWINPUTHEADER));
            if (GetRawInputData(hRawInput, RID_INPUT, IntPtr.Zero, ref size, hdrSize) != 0 || size == 0) return;

            if (size > _rawBufSize)
            {
                if (_rawBuf != IntPtr.Zero) Marshal.FreeHGlobal(_rawBuf);
                _rawBufSize = Math.Max(size, 256u);
                _rawBuf = Marshal.AllocHGlobal((int)_rawBufSize);
            }

            if (GetRawInputData(hRawInput, RID_INPUT, _rawBuf, ref size, hdrSize) == unchecked((uint)-1)) return;

            long nowQpc;
            QueryPerformanceCounter(out nowQpc);

            RAWINPUTHEADER hdr = (RAWINPUTHEADER)Marshal.PtrToStructure(_rawBuf, typeof(RAWINPUTHEADER));
            if (hdr.dwType == RIM_TYPEMOUSE)
            {
                RAWMOUSE m = (RAWMOUSE)Marshal.PtrToStructure(IntPtr.Add(_rawBuf, (int)hdrSize), typeof(RAWMOUSE));
                ProcessMouse(hdr.hDevice, ref m, nowQpc);
            }
            else if (hdr.dwType == RIM_TYPEKEYBOARD)
            {
                lock (SyncRoot)
                {
                    _totalKbPackets++;
                    _lastKbQpc = nowQpc;
                    _kbDuringGap++;
                }
            }
        }

        private static void ProcessMouse(IntPtr hDevice, ref RAWMOUSE m, long nowQpc)
        {
            lock (SyncRoot)
            {
                _totalMousePackets++;

                long bucket100Ms = (long)(((double)(nowQpc - _startQpc) / _qpcFreq) * 10.0);
                if (bucket100Ms != _currentBucketIdx)
                {
                    int prevHz = _currentBucketMousePkts * 10;
                    if (prevHz > _peakMouseHz) _peakMouseHz = prevHz;
                    _currentBucketIdx = bucket100Ms;
                    _currentBucketMousePkts = 1;
                }
                else
                {
                    _currentBucketMousePkts++;
                    int liveHz = _currentBucketMousePkts * 10;
                    if (liveHz > _peakMouseHz) _peakMouseHz = liveHz;
                }

                DeviceTracker dt;
                if (!Devices.TryGetValue(hDevice, out dt))
                {
                    string path = ResolveDevicePath(hDevice);
                    dt = new DeviceTracker
                    {
                        Handle = hDevice,
                        DevicePath = path,
                        ShortId = ExtractShortVidPid(path),
                        WindowStartQpc = nowQpc
                    };
                    Devices[hDevice] = dt;
                }
                dt.PacketCount++;

                bool wasHeld = dt.ButtonsHeldMask != 0;
                if ((m.usButtonFlags & RI_MOUSE_LEFT_BUTTON_DOWN) != 0) dt.ButtonsHeldMask |= 1;
                if ((m.usButtonFlags & RI_MOUSE_LEFT_BUTTON_UP) != 0) dt.ButtonsHeldMask &= ~1;
                if ((m.usButtonFlags & RI_MOUSE_RIGHT_BUTTON_DOWN) != 0) dt.ButtonsHeldMask |= 2;
                if ((m.usButtonFlags & RI_MOUSE_RIGHT_BUTTON_UP) != 0) dt.ButtonsHeldMask &= ~2;
                if ((m.usButtonFlags & RI_MOUSE_MIDDLE_BUTTON_DOWN) != 0) dt.ButtonsHeldMask |= 4;
                if ((m.usButtonFlags & RI_MOUSE_MIDDLE_BUTTON_UP) != 0) dt.ButtonsHeldMask &= ~4;

                if (dt.LastQpc > 0)
                {
                    double dtMs = (double)(nowQpc - dt.LastQpc) * 1000.0 / _qpcFreq;
                    if (dtMs > 0.02 && dtMs < dt.MinIntervalMs) dt.MinIntervalMs = dtMs;

                    bool activeBurst = dt.PacketsIn150Ms >= 5 || wasHeld;
                    if (activeBurst && dtMs < 4000.0)
                    {
                        if (dtMs > dt.WorstActiveGapMs) dt.WorstActiveGapMs = dtMs;
                        if (dtMs > _worstActiveMouseGapMs) _worstActiveMouseGapMs = dtMs;
                        if (dtMs >= 15.0) _gapsOver15Ms++;
                        if (dtMs >= 40.0) _gapsOver40Ms++;
                        if (dtMs >= 100.0) _gapsOver100Ms++;

                        double anomalyFloor = wasHeld ? 120.0 : 80.0;
                        if (dtMs >= anomalyFloor)
                        {
                            double sinceLast = (double)(nowQpc - _lastGapAnomalyQpc) / _qpcFreq;
                            if (sinceLast >= 1.0)
                            {
                                _lastGapAnomalyQpc = nowQpc;
                                bool kbAlive = _kbDuringGap > 0 && _lastKbQpc > dt.LastQpc;
                                RecordAnomalyLocked(nowQpc, "MOUSE_GAP", string.Format(
                                    CultureInfo.InvariantCulture,
                                    "dev={0} gap_ms={1:F2} prev150ms_pkts={2} btn_held={3} kb_alive_during_gap={4} fg={5}",
                                    dt.ShortId, dtMs, dt.PacketsIn150Ms, wasHeld, kbAlive, _foregroundProc));
                            }
                        }
                    }

                    double winElapsedMs = (double)(nowQpc - dt.WindowStartQpc) * 1000.0 / _qpcFreq;
                    if (dtMs > 50.0 || winElapsedMs > 150.0)
                    {
                        dt.WindowStartQpc = nowQpc;
                        dt.PacketsIn150Ms = 1;
                    }
                    else
                    {
                        dt.PacketsIn150Ms++;
                    }
                }
                else
                {
                    dt.PacketsIn150Ms = 1;
                }

                dt.LastQpc = nowQpc;
                _kbDuringGap = 0;
            }
        }

        private static void HandleDeviceChange(int changeKind, IntPtr hDevice)
        {
            long nowQpc;
            QueryPerformanceCounter(out nowQpc);
            double relSec = (double)(nowQpc - _startQpc) / _qpcFreq;

            // Initial startup enumeration emits GIDC_ARRIVAL for already-present devices
            if (changeKind == GIDC_ARRIVAL && relSec < 1.5) return;

            string path = ResolveDevicePath(hDevice);
            string shortId = ExtractShortVidPid(path);

            lock (SyncRoot)
            {
                if (changeKind == GIDC_ARRIVAL)
                {
                    _pnpArrivals++;
                    RecordAnomalyLocked(nowQpc, "PNP_ARRIVAL", "dev=" + shortId + " fg=" + _foregroundProc);
                }
                else if (changeKind == GIDC_REMOVAL)
                {
                    _pnpRemovals++;
                    RecordAnomalyLocked(nowQpc, "PNP_REMOVAL", "dev=" + shortId + " fg=" + _foregroundProc);
                    Devices.Remove(hDevice);
                    NameCache.Remove(hDevice);
                }
            }
        }

        private static void TimerWatchdogLoop()
        {
            IntPtr hTimer = CreateWaitableTimerEx(IntPtr.Zero, null, CREATE_WAITABLE_TIMER_HIGH_RESOLUTION, TIMER_ALL_ACCESS);
            bool hasHiResTimer = hTimer != IntPtr.Zero;
            const double targetMs = 10.0;

            long prevQpc;
            QueryPerformanceCounter(out prevQpc);

            while (_running)
            {
                if (hasHiResTimer)
                {
                    long due100Ns = -(long)(targetMs * 10000.0);
                    SetWaitableTimer(hTimer, ref due100Ns, 0, IntPtr.Zero, IntPtr.Zero, false);
                    WaitForSingleObject(hTimer, 2000);
                }
                else
                {
                    Thread.Sleep(10);
                }

                if (!_running) break;

                long nowQpc;
                QueryPerformanceCounter(out nowQpc);
                double elapsedMs = (double)(nowQpc - prevQpc) * 1000.0 / _qpcFreq;
                double jitterMs = Math.Max(0.0, elapsedMs - targetMs);
                prevQpc = nowQpc;

                lock (SyncRoot)
                {
                    if (jitterMs > _worstTimerJitterMs) _worstTimerJitterMs = jitterMs;
                    if (jitterMs >= 40.0)
                    {
                        _timerStallsOver40Ms++;
                        RecordAnomalyLocked(nowQpc, "TIMER_STALL", string.Format(
                            CultureInfo.InvariantCulture,
                            "jitter_ms={0:F2} elapsed_ms={1:F2} fg={2}",
                            jitterMs, elapsedMs, _foregroundProc));
                    }
                }
            }

            if (hasHiResTimer) CloseHandle(hTimer);
        }

        private static void LifecycleAndForegroundLoop()
        {
            while (_running)
            {
                Thread.Sleep(200);
                if (!_running) break;

                long nowQpc;
                QueryPerformanceCounter(out nowQpc);
                double elapsedSec = (double)(nowQpc - _startQpc) / _qpcFreq;

                if (_durationSeconds > 0 && elapsedSec >= _durationSeconds)
                {
                    RequestShutdown("duration_reached");
                    break;
                }

                if (!string.IsNullOrEmpty(_stopFilePath) && File.Exists(_stopFilePath))
                {
                    try { File.Delete(_stopFilePath); } catch { }
                    RequestShutdown("stopfile_signal");
                    break;
                }

                try
                {
                    IntPtr fg = GetForegroundWindow();
                    if (fg != IntPtr.Zero)
                    {
                        uint pid;
                        GetWindowThreadProcessId(fg, out pid);
                        if (pid != 0)
                        {
                            _foregroundProc = Process.GetProcessById((int)pid).ProcessName + "(" + pid + ")";
                        }
                    }
                }
                catch { }
            }
        }

        private static void RecordAnomalyLocked(long qpc, string kind, string detail)
        {
            if (Anomalies.Count >= 500) Anomalies.RemoveAt(0);
            Anomalies.Add(new AnomalyRecord
            {
                TimestampIso = DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture),
                RelSec = (double)(qpc - _startQpc) / _qpcFreq,
                Kind = kind,
                Detail = detail
            });
        }

        private static int EstimatePollingTier(int peakHz)
        {
            if (peakHz >= 5500) return 8000;
            if (peakHz >= 2800) return 4000;
            if (peakHz >= 1400) return 2000;
            if (peakHz >= 700) return 1000;
            if (peakHz >= 350) return 500;
            if (peakHz >= 100) return 125;
            return 0;
        }

        private static string BuildDiagnosisHint()
        {
            if (_pnpRemovals > 0)
                return "USB/HID bus surprise removal (PNP_REMOVAL) observed during session -> check xHCI hop topology, hub sharing, and 4-layer USB selective suspend.";
            if (_timerStallsOver40Ms > 0)
                return "OS scheduler / kernel DPC stall >= 40ms observed -> inspect WPR ETL trace (xperf -a dpcisr) for offending kernel driver.";
            if (_worstActiveMouseGapMs >= 80.0)
                return "RawInput packet gap >= 80ms during active movement with normal OS timer jitter -> likely 2.4 GHz RF interference (move dongle onto shielded USB 2.0 desk extension away from USB 3.x SSDs/Wi-Fi) or peripheral wireless link stall.";
            return "Clean RawInput & OS scheduler telemetry (no severe transport gaps, PnP drops, or >=40ms timer stalls recorded).";
        }

        private static void WriteSummaryOnce(string exitReason)
        {
            if (Interlocked.Exchange(ref _summaryWritten, 1) != 0) return;

            long endQpc;
            QueryPerformanceCounter(out endQpc);
            double durationSec = Math.Max(0.0, (double)(endQpc - _startQpc) / _qpcFreq);

            StringBuilder sb = new StringBuilder(4096);
            lock (SyncRoot)
            {
                int tierHz = EstimatePollingTier(_peakMouseHz);
                string hint = BuildDiagnosisHint();

                sb.AppendLine("{");
                sb.AppendLine("  \"schema_version\": \"1.0.0\",");
                sb.AppendLine("  \"hook_free_passive_rawinput\": true,");
                sb.AppendLine("  \"started_utc\": \"" + EscapeJson(_startUtc.ToString("o", CultureInfo.InvariantCulture)) + "\",");
                sb.AppendLine("  \"ended_utc\": \"" + EscapeJson(DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture)) + "\",");
                sb.AppendLine("  \"exit_reason\": \"" + EscapeJson(exitReason) + "\",");
                sb.AppendLine(string.Format(CultureInfo.InvariantCulture, "  \"duration_sec\": {0:F3},", durationSec));
                sb.AppendLine(string.Format(CultureInfo.InvariantCulture, "  \"total_mouse_packets\": {0},", _totalMousePackets));
                sb.AppendLine(string.Format(CultureInfo.InvariantCulture, "  \"total_keyboard_packets\": {0},", _totalKbPackets));
                sb.AppendLine(string.Format(CultureInfo.InvariantCulture, "  \"peak_mouse_hz\": {0},", _peakMouseHz));
                sb.AppendLine(string.Format(CultureInfo.InvariantCulture, "  \"estimated_polling_tier_hz\": {0},", tierHz));
                sb.AppendLine(string.Format(CultureInfo.InvariantCulture, "  \"worst_active_mouse_gap_ms\": {0:F3},", _worstActiveMouseGapMs));
                sb.AppendLine(string.Format(CultureInfo.InvariantCulture, "  \"gaps_over_15ms\": {0},", _gapsOver15Ms));
                sb.AppendLine(string.Format(CultureInfo.InvariantCulture, "  \"gaps_over_40ms\": {0},", _gapsOver40Ms));
                sb.AppendLine(string.Format(CultureInfo.InvariantCulture, "  \"gaps_over_100ms\": {0},", _gapsOver100Ms));
                sb.AppendLine(string.Format(CultureInfo.InvariantCulture, "  \"worst_timer_jitter_ms\": {0:F3},", _worstTimerJitterMs));
                sb.AppendLine(string.Format(CultureInfo.InvariantCulture, "  \"timer_stalls_over_40ms\": {0},", _timerStallsOver40Ms));
                sb.AppendLine(string.Format(CultureInfo.InvariantCulture, "  \"pnp_arrivals\": {0},", _pnpArrivals));
                sb.AppendLine(string.Format(CultureInfo.InvariantCulture, "  \"pnp_removals\": {0},", _pnpRemovals));
                sb.AppendLine("  \"diagnosis_hint\": \"" + EscapeJson(hint) + "\",");

                sb.AppendLine("  \"devices\": [");
                int dIdx = 0;
                foreach (var kv in Devices)
                {
                    DeviceTracker dt = kv.Value;
                    double minInt = dt.MinIntervalMs == double.MaxValue ? 0.0 : dt.MinIntervalMs;
                    string comma = (++dIdx < Devices.Count) ? "," : "";
                    sb.AppendLine(string.Format(
                        CultureInfo.InvariantCulture,
                        "    {{ \"short_id\": \"{0}\", \"packets\": {1}, \"min_interval_ms\": {2:F3}, \"worst_active_gap_ms\": {3:F3}, \"path\": \"{4}\" }}{5}",
                        EscapeJson(dt.ShortId), dt.PacketCount, minInt, dt.WorstActiveGapMs, EscapeJson(dt.DevicePath), comma));
                }
                sb.AppendLine("  ],");

                sb.AppendLine("  \"anomalies\": [");
                for (int i = 0; i < Anomalies.Count; i++)
                {
                    AnomalyRecord ar = Anomalies[i];
                    string comma = (i + 1 < Anomalies.Count) ? "," : "";
                    sb.AppendLine(string.Format(
                        CultureInfo.InvariantCulture,
                        "    {{ \"ts\": \"{0}\", \"rel_sec\": {1:F3}, \"kind\": \"{2}\", \"detail\": \"{3}\" }}{4}",
                        EscapeJson(ar.TimestampIso), ar.RelSec, EscapeJson(ar.Kind), EscapeJson(ar.Detail), comma));
                }
                sb.AppendLine("  ]");
                sb.AppendLine("}");
            }

            try
            {
                File.WriteAllText(_outputJsonPath, sb.ToString(), new UTF8Encoding(false));
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("Failed to write summary JSON: " + ex.Message);
            }
        }

        private static string EscapeJson(string s)
        {
            if (string.IsNullOrEmpty(s)) return "";
            return s
                .Replace("\\", "\\\\")
                .Replace("\"", "\\\"")
                .Replace("\r", " ")
                .Replace("\n", " ")
                .Replace("\t", " ");
        }
    }
}
