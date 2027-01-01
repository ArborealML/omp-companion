#Requires -Version 5.1
[CmdletBinding(SupportsShouldProcess)]
param([switch] $Remove)

$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT' -or -not [Environment]::Is64BitProcess) {
    throw 'Run this script in 64-bit PowerShell on Windows.'
}
if (-not (Test-Path -LiteralPath (Join-Path ([Environment]::SystemDirectory) 'nvapi64.dll'))) {
    throw 'No NVIDIA display driver found. No settings changed.'
}

if (-not ('Arbalest.GSyncExclusion' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

namespace Arbalest {
    public static class GSyncExclusion {
        const string Exe = "arbalest.exe";
        const string ProfileName = "Arbalest (G-SYNC exclusion)";
        const int ExecutableNotFound = -166, SettingNotFound = -160;
        const uint VrrAppOverride = 0x10A879CF, ForceOff = 1;
        const uint VrrRequestState = 0x10A879AC;

        // NVIDIA NVAPI: nvapi.h (DRS structures), nvapi_interface.h (entry
        // points), NvApiDriverSettings.h (VRR values). https://github.com/NVIDIA/nvapi
        [DllImport("nvapi64.dll", EntryPoint = "nvapi_QueryInterface")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern IntPtr Query(uint id);

        delegate int Library();
        delegate int Open(out IntPtr session);
        delegate int Session(IntPtr session);
        delegate int FindApp(IntPtr session, [MarshalAs(UnmanagedType.LPWStr)] string name,
                             out IntPtr profile, ref Application app);
        delegate int CreateProfile(IntPtr session, ref Profile info, out IntPtr profile);
        delegate int GetProfileInfo(IntPtr session, IntPtr profile, ref Profile info);
        delegate int CreateApplication(IntPtr session, IntPtr profile, ref Application app);
        delegate int GetSetting(IntPtr session, IntPtr profile, uint id, ref Setting setting);
        delegate int SetSetting(IntPtr session, IntPtr profile, ref Setting setting);
        delegate int DeleteProfile(IntPtr session, IntPtr profile);

        static T Api<T>(uint id) where T : class {
            IntPtr address = Query(id);
            if (address == IntPtr.Zero) throw new NotSupportedException("Unsupported NVIDIA driver: " + typeof(T).Name);
            return (T)(object)Marshal.GetDelegateForFunctionPointer(address, typeof(T));
        }

        static void Check(int status, string operation) {
            if (status != 0) throw new InvalidOperationException(operation + " failed (NVAPI " + status + ").");
        }

        const int Chars = 2048;
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct Profile {
            public uint Version;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = Chars)] public string Name;
            public uint GpuSupport, Predefined, AppCount, SettingCount;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct Application {
            public uint Version, Predefined;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = Chars)] public string Name;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = Chars)] public string FriendlyName;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = Chars)] public string Launcher;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = Chars)] public string FileInFolder;
            public uint Flags;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = Chars)] public string CommandLine;
        }

        // NVDRS_SETTING_V1, DWORD only. Each value union is sized for a
        // 4096-byte binary payload plus its 4-byte length, packed to 4 bytes.
        const int ValueBytes = 4100, HeaderBytes = 4 + Chars * 2 + 5 * 4;
        [StructLayout(LayoutKind.Explicit, Size = HeaderBytes + 2 * ValueBytes)]
        struct Setting {
            [FieldOffset(0)] public uint Version;
            [FieldOffset(4 + Chars * 2)] public uint Id;
            [FieldOffset(12 + Chars * 2)] public uint Location;
            [FieldOffset(HeaderBytes + ValueBytes)] public uint Current;
        }

        static uint Version<T>(uint revision) {
            return (revision << 16) | (uint)Marshal.SizeOf(typeof(T));
        }

        static uint? LocalSetting(IntPtr session, IntPtr profile, uint id) {
            var setting = new Setting { Version = Version<Setting>(1) };
            int result = Api<GetSetting>(0x73BF8338)(session, profile, id, ref setting);
            if (result == SettingNotFound) return null;
            Check(result, "Read setting");
            return setting.Location == 0 ? (uint?)setting.Current : null;
        }

        // Stage changes in a private DRS session. Only SaveSettings persists them.
        public static bool Stage(IntPtr session, bool remove) {
            var app = new Application { Version = Version<Application>(4) };
            var info = new Profile { Version = Version<Profile>(1) };
            IntPtr profile;
            int result = Api<FindApp>(0xEEE566B2)(session, Exe.PadRight(Chars, '\0'), out profile, ref app);
            if (result == ExecutableNotFound) {
                if (remove) return false;
                info.Name = ProfileName;
                Check(Api<CreateProfile>(0xCC176068)(session, ref info, out profile), "Create profile");
                app = new Application { Version = Version<Application>(4), Name = Exe, FriendlyName = "Arbalest" };
                Check(Api<CreateApplication>(0x4347A9DE)(session, profile, ref app), "Associate arbalest.exe");
                // Do not request FIXED_REFRESH: it can cause flicker over other windows.
                var setting = new Setting { Version = Version<Setting>(1), Id = VrrAppOverride, Current = ForceOff };
                Check(Api<SetSetting>(0x577DD202)(session, profile, ref setting), "Exclude Arbalest from G-SYNC");
                return true;
            }

            Check(result, "Find arbalest.exe");
            Check(Api<GetProfileInfo>(0x61CD6FD6)(session, profile, ref info), "Read profile");
            bool excluded = LocalSetting(session, profile, VrrAppOverride) == ForceOff &&
                            LocalSetting(session, profile, VrrRequestState) == null;
            if (!remove && excluded) return false;
            if (!remove || !excluded || info.Name != ProfileName || info.Predefined != 0 ||
                info.AppCount != 1 || info.SettingCount != 1 || app.Name != Exe || app.Predefined != 0) {
                throw new InvalidOperationException("Existing NVIDIA profile left unchanged: " + info.Name);
            }
            Check(Api<DeleteProfile>(0x17093206)(session, profile), "Remove exclusion profile");
            return true;
        }

        public static bool Apply(bool remove, bool save) {
            Check(Api<Library>(0x0150E828)(), "Initialize NVAPI");
            try {
                IntPtr session;
                Check(Api<Open>(0x0694D52E)(out session), "Open driver settings");
                try {
                    Check(Api<Session>(0x375DBD6B)(session), "Load driver settings");
                    if (!Stage(session, remove)) return false;
                    if (save) Check(Api<Session>(0xFCBC7E14)(session), "Save driver settings");
                    return true;
                } finally { Api<Session>(0xDAD9CFF8)(session); }
            } finally { Api<Library>(0xD22BDD7E)(); }
        }
    }
}
'@
}

$action = if ($Remove) { 'Remove G-SYNC exclusion' } else { 'Exclude from G-SYNC' }
$save = $PSCmdlet.ShouldProcess('NVIDIA application profile for arbalest.exe', $action)
if (-not $save -and -not $WhatIfPreference) { return }
if (-not [Arbalest.GSyncExclusion]::Apply($Remove.IsPresent, $save)) {
    'No NVIDIA profile change needed.'
} elseif ($save) {
    'NVIDIA profile updated. Fully quit and reopen Arbalest.'
}
