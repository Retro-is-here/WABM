#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
============================================================================
 WinAPI Behavior Mapper  (IDAPython)   v1.7.0
============================================================================
 Author    : Retro   |  GitHub  : https://github.com/Retro-is-here
 Contact   : Telegram @AreYou_Lost
============================================================================
 Analyzes the Windows APIs used by a binary, classifies them by behavior
 category and Windows subsystem, extracts IOCs (URL / IP / domain) and
 suspicious strings, computes a binary risk score, builds an interactive
 API <-> function relationship graph, detects suspicious behavior chains
 (injection, persistence, anti-analysis, C2, ...) and exports a
 self-contained dark-themed HTML dashboard + JSON + CSV + Markdown +
 Graphviz DOT reports.

 Tested on : IDA Pro 9.4 (IDAPython 3.x)   | should also work on IDA 8.x
 Usage     : File -> Script file... (Alt+F7) -> select this file
             or: Edit -> Plugins -> WinAPI Behavior Mapper  (Ctrl-Shift-W)
             or from IDAPython console:
                 exec(open(r"<path>/winapi_behavior_mapper.py").read())

 Outputs (saved next to the .idb / .i64 database):
     WinAPI_Behavior_Report.html    dark dashboard (open in any browser)
     WinAPI_Behavior_Report.json    full machine-readable results
     WinAPI_Behavior_Report.csv     flat API inventory (Excel friendly)
     WinAPI_Behavior_Summary.md     quick markdown triage summary
     WinAPI_Call_Graph.dot          call graph for Graphviz / yEd

 Offline demo (no IDA needed):
     python winapi_behavior_mapper.py --demo [output.html]

 DISCLAIMER: for defensive research / malware analysis education only.
============================================================================
"""

import os
import re
import sys
import csv
import json
import time
import datetime

try:
    import html as _html
except ImportError:
    _html = None

__tool__ = "WinAPI Behavior Mapper"
__version__ = "1.7.0"
AUTHOR_NAME = "Retro"
AUTHOR_GITHUB = "https://github.com/Retro-is-here"
AUTHOR_TELEGRAM = "@AreYou_Lost"
AUTHOR_TELEGRAM_URL = "https://t.me/AreYou_Lost"

                                                                             
               
                                                                             
try:
    import idaapi
    import idautils
    import idc
    import ida_nalt
    import ida_funcs
    import ida_name
    import ida_kernwin
    IN_IDA = True
except Exception:
    IN_IDA = False

                                                                             
                       
                                                                             
CAT_PROCESS = "Process Management"
CAT_THREAD = "Thread Management"
CAT_MEMORY = "Memory Management"
CAT_REGISTRY = "Registry Operations"
CAT_NETWORK = "Networking"
CAT_FILE = "File Operations"
CAT_SYNC = "Synchronization"
CAT_SECURITY = "Security & Tokens"
CAT_CRYPTO = "Cryptography"
CAT_GUI = "GUI & Input"
CAT_ANTI = "Anti-Analysis"
CAT_DYN = "Dynamic Loading"
CAT_INFO = "Information Discovery"
CAT_SERVICE = "Services"
CAT_COM = "COM / OLE"
CAT_OTHER = "Other / Unclassified"
CAT_DYNAPI = "Dynamically Resolved"

CATEGORY_ORDER = [
    CAT_PROCESS, CAT_THREAD, CAT_MEMORY, CAT_REGISTRY, CAT_NETWORK,
    CAT_FILE, CAT_SYNC, CAT_SECURITY, CAT_CRYPTO, CAT_GUI, CAT_ANTI,
    CAT_DYN, CAT_INFO, CAT_SERVICE, CAT_COM, CAT_DYNAPI, CAT_OTHER,
]

CAT_COLORS = {
    CAT_PROCESS: "#e05e5e",
    CAT_THREAD: "#e0a34e",
    CAT_MEMORY: "#5b9bd5",
    CAT_REGISTRY: "#58b558",
    CAT_NETWORK: "#b56fb5",
    CAT_FILE: "#d5c25b",
    CAT_SYNC: "#6fb5b5",
    CAT_SECURITY: "#d57ab0",
    CAT_CRYPTO: "#7ad0c0",
    CAT_GUI: "#9a8ae0",
    CAT_ANTI: "#ff6b6b",
    CAT_DYN: "#c9a227",
    CAT_INFO: "#a0a8b8",
    CAT_SERVICE: "#88a0c8",
    CAT_COM: "#c88ac8",
    CAT_DYNAPI: "#63c9d3",
    CAT_OTHER: "#8a8a8a",
}

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
SEV_LABEL = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM",
             "low": "LOW"}

                                                                             
                                               
                                                                             
DLL_SUBSYSTEM = {
    "kernel32.dll": "Win32 Subsystem (KernelBase)",
    "kernelbase.dll": "Win32 Subsystem (KernelBase)",
    "ntdll.dll": "Native Subsystem (NT kernel)",
    "user32.dll": "GUI Subsystem (win32k)",
    "gdi32.dll": "Graphics Subsystem (GDI)",
    "advapi32.dll": "Security / Registry Subsystem",
    "ws2_32.dll": "Winsock Network Subsystem",
    "wsock32.dll": "Winsock Network Subsystem",
    "wininet.dll": "Internet Subsystem (WinINet)",
    "winhttp.dll": "HTTP Subsystem (WinHTTP)",
    "urlmon.dll": "URL Monikers (OLE / Download)",
    "shell32.dll": "Shell Subsystem",
    "shlwapi.dll": "Shell Utility Subsystem",
    "crypt32.dll": "Crypto Subsystem (CryptoAPI)",
    "bcrypt.dll": "Crypto Subsystem (CNG)",
    "ncrypt.dll": "Crypto Subsystem (CNG)",
    "dnsapi.dll": "DNS Subsystem",
    "iphlpapi.dll": "IP Helper API",
    "netapi32.dll": "Network Management API",
    "secur32.dll": "Authentication Subsystem (SSPI)",
    "userenv.dll": "User Environment API",
    "mpr.dll": "Multiple Provider Router",
    "ole32.dll": "COM Subsystem",
    "oleaut32.dll": "COM Automation",
    "comctl32.dll": "Common Controls",
    "psapi.dll": "Process Status API",
    "wintrust.dll": "WinTrust Verification",
    "ucrtbase.dll": "C Runtime (UCRT)",
    "msvcrt.dll": "C Runtime (MSVCRT)",
    "msvcp140.dll": "C++ Runtime",
    "dbghelp.dll": "Debug Helper",
    "setupapi.dll": "Device Installation API",
    "version.dll": "Version API",
    "winmm.dll": "Multimedia API",
    "imagehlp.dll": "Image Helper API",
}

                                                                             
                                                      
                                                                             
API_DB = {}


def _add(cat, risk, *names):
    for n in names:
        API_DB[n.lower()] = {"name": n, "cat": cat, "risk": risk}


                                                                              
_add(CAT_PROCESS, "high", "CreateProcessA", "CreateProcessW", "OpenProcess",
     "NtOpenProcess", "TerminateProcess", "WriteProcessMemory", "WinExec",
     "NtCreateThreadEx", "NtSuspendProcess", "NtResumeProcess",
     "CreateProcessAsUserW", "CreateProcessWithLogonW",
     "CreateProcessWithTokenW", "ReadProcessMemory")
_add(CAT_PROCESS, "medium", "NtSetInformationProcess", "SetProcessDEPPolicy",
     "SetProcessMitigationPolicy")
_add(CAT_PROCESS, "low", "ExitProcess", "GetExitCodeProcess")
_add(CAT_PROCESS, "info", "GetCurrentProcess", "GetCurrentProcessId",
     "GetProcessId", "GetProcessHeaps", "Process32FirstW", "Process32FirstA",
     "Process32NextW", "Process32NextA", "CreateToolhelp32Snapshot",
     "EnumProcesses", "GetModuleFileNameA", "GetModuleFileNameW",
     "GetCommandLineA", "GetCommandLineW", "K32EnumProcesses",
     "K32GetModuleFileNameExW", "QueryFullProcessImageNameA",
     "QueryFullProcessImageNameW", "ProcessIdToSessionId")

                                                                              
_add(CAT_THREAD, "high", "CreateRemoteThread", "CreateRemoteThreadEx",
     "RtlCreateUserThread", "QueueUserAPC", "QueueUserAPC2",
     "NtQueueApcThread", "SetThreadContext", "TerminateThread")
_add(CAT_THREAD, "medium", "CreateThread", "SuspendThread", "ResumeThread",
     "AttachThreadInput")
_add(CAT_THREAD, "low", "SetThreadPriority", "ExitThread")
_add(CAT_THREAD, "info", "GetCurrentThread", "GetCurrentThreadId",
     "GetExitCodeThread", "SwitchToThread", "GetThreadId", "TlsAlloc",
     "TlsGetValue", "TlsSetValue", "TlsFree", "GetThreadContext")

                                                                              
_add(CAT_MEMORY, "high", "VirtualAllocEx", "NtAllocateVirtualMemoryEx",
     "NtUnmapViewOfSection", "ZwUnmapViewOfSection")
_add(CAT_MEMORY, "medium", "VirtualAlloc", "VirtualProtect", "VirtualProtectEx",
     "NtAllocateVirtualMemory", "NtProtectVirtualMemory", "NtReadVirtualMemory",
     "NtWriteVirtualMemory", "RtlMoveMemory", "RtlCopyMemory",
     "MapViewOfFile", "MapViewOfFileEx", "CreateFileMappingA",
     "CreateFileMappingW", "OpenFileMappingA", "OpenFileMappingW",
     "NtMapViewOfSection", "NtCreateSection", "RtlDecompressBuffer",
     "SystemFunction032", "lstrcpyA", "lstrcpyW")
_add(CAT_MEMORY, "low", "VirtualFree", "VirtualFreeEx", "GlobalAlloc",
     "GlobalFree", "LocalAlloc", "LocalFree", "HeapCreate", "HeapAlloc",
     "HeapFree", "HeapReAlloc", "HeapDestroy", "UnmapViewOfFile",
     "NtFreeVirtualMemory", "memcpy", "memmove", "lstrcpynA", "lstrcpynW")
_add(CAT_MEMORY, "info", "VirtualQuery", "VirtualQueryEx", "GlobalLock",
     "GlobalUnlock", "GetProcessHeap", "HeapSize", "HeapValidate",
     "RtlZeroMemory", "RtlFillMemory", "memset", "NtQueryVirtualMemory",
     "GetWriteWatch")

                                                                              
_add(CAT_REGISTRY, "medium", "RegCreateKeyExA", "RegCreateKeyExW",
     "RegSetValueExA", "RegSetValueExW", "RegDeleteKeyA", "RegDeleteKeyW",
     "RegDeleteKeyExA", "RegDeleteKeyExW", "RegDeleteValueA",
     "RegDeleteValueW", "RegLoadKeyA", "RegLoadKeyW", "RegSaveKeyA",
     "RegSaveKeyW", "RegConnectRegistryA", "RegConnectRegistryW",
     "RegRestoreKeyA", "RegRestoreKeyW", "RegSetValueA", "RegSetValueW")
_add(CAT_REGISTRY, "low", "RegOpenKeyExA", "RegOpenKeyExW", "RegOpenKeyA",
     "RegOpenKeyW")
_add(CAT_REGISTRY, "info", "RegQueryValueExA", "RegQueryValueExW",
     "RegQueryValueA", "RegQueryValueW", "RegCloseKey", "RegEnumKeyExA",
     "RegEnumKeyExW", "RegEnumValueA", "RegEnumValueW", "RegQueryInfoKeyA",
     "RegQueryInfoKeyW", "RegQueryReflectionKey")

                                                                              
_add(CAT_NETWORK, "high", "InternetOpenUrlA", "InternetOpenUrlW",
     "URLDownloadToFileA", "URLDownloadToFileW", "URLDownloadToCacheFileA",
     "URLDownloadToCacheFileW")
_add(CAT_NETWORK, "medium", "socket", "WSASocketW", "WSASocketA", "connect",
     "WSAConnect", "bind", "listen", "accept", "send", "recv", "WSASend",
     "WSARecv", "sendto", "recvfrom", "InternetOpenA", "InternetOpenW",
     "InternetConnectA", "InternetConnectW", "InternetReadFile",
     "InternetReadFileExA", "InternetReadFileExW", "WinHttpOpen",
     "WinHttpConnect", "WinHttpSendRequest", "WinHttpReceiveResponse",
     "WinHttpReadData", "WinHttpAddRequestHeaders", "WinHttpSetCredentials",
     "HttpOpenRequestA", "HttpOpenRequestW", "HttpSendRequestA",
     "HttpSendRequestW", "HttpQueryInfoA", "HttpQueryInfoW",
     "FtpGetFileA", "FtpGetFileW", "FtpPutFileA", "FtpPutFileW",
     "DnsQuery_A", "DnsQuery_W", "DnsQueryEx", "InternetQueryDataAvailable",
     "InternetSetFilePointer")
_add(CAT_NETWORK, "low", "WSAStartup", "closesocket", "shutdown",
     "setsockopt", "WSAIoctl", "WSACreateEvent", "WSAEventSelect",
     "WSAAsyncSelect", "InternetCloseHandle", "InternetSetOptionA",
     "InternetSetOptionW", "WinHttpCloseHandle", "WinHttpSetOption",
     "WinHttpSetTimeouts", "WinHttpQueryAuthSchemes")
_add(CAT_NETWORK, "info", "select", "inet_addr", "inet_ntoa", "inet_pton",
     "inet_ntop", "InetPtonA", "InetPtonW", "htons", "htonl", "ntohs",
     "ntohl", "gethostbyname", "getaddrinfo", "GetAddrInfoW", "freeaddrinfo",
     "FreeAddrInfoW", "getsockname", "getpeername", "gethostname",
     "WinHttpQueryHeaders", "WinHttpCrackUrl", "WSACleanup",
     "WSAGetLastError", "WSASetLastError", "ioctlsocket",
     "GetAdaptersInfo", "GetAdaptersAddresses", "GetNetworkParams")

                                                                              
_add(CAT_FILE, "medium", "CreateFileA", "CreateFileW", "DeleteFileA",
     "DeleteFileW", "MoveFileExA", "MoveFileExW", "CopyFileA", "CopyFileW",
     "SHFileOperationA", "SHFileOperationW", "CreateFileTransactedA",
     "CreateFileTransactedW", "WriteFile", "DeviceIoControl",
     "PathFileExistsA", "PathFileExistsW", "SetEndOfFile")
_add(CAT_FILE, "low", "MoveFileA", "MoveFileW", "SetFileAttributesA",
     "SetFileAttributesW", "OpenFile", "SetFilePointer", "SetFilePointerEx",
     "SetFileTime", "LockFile", "LockFileEx", "UnlockFile")
_add(CAT_FILE, "info", "ReadFile", "ReadFileEx", "WriteFileEx", "CloseHandle",
     "GetFileAttributesA", "GetFileAttributesW", "FindFirstFileA",
     "FindFirstFileW", "FindNextFileA", "FindNextFileW", "FindClose",
     "GetFileSize", "GetFileSizeEx", "GetFileType", "FlushFileBuffers",
     "GetTempPathA", "GetTempPathW", "GetTempFileNameA", "GetTempFileNameW",
     "GetFileInformationByHandle", "GetCurrentDirectoryA",
     "GetCurrentDirectoryW")

                                                                              
_add(CAT_SYNC, "medium", "CreateMutexA", "CreateMutexW", "OpenMutexA",
     "OpenMutexW")
_add(CAT_SYNC, "low", "CreateSemaphoreA", "CreateSemaphoreW",
     "ReleaseSemaphore", "CreateEventA", "CreateEventW", "OpenEventA",
     "OpenEventW", "SetEvent", "ResetEvent", "ReleaseMutex",
     "CreateWaitableTimerA", "CreateWaitableTimerW", "SetWaitableTimer",
     "CreateWaitableTimerExA", "CreateWaitableTimerExW")
_add(CAT_SYNC, "info", "WaitForSingleObject", "WaitForMultipleObjects",
     "Sleep", "SleepEx", "NtDelayExecution", "NtYieldExecution",
     "InitializeCriticalSection", "EnterCriticalSection",
     "LeaveCriticalSection", "DeleteCriticalSection")

                                                                              
_add(CAT_SECURITY, "high", "AdjustTokenPrivileges", "ImpersonateSelf",
     "DuplicateTokenEx", "SetTokenInformation", "LogonUserA", "LogonUserW")
_add(CAT_SECURITY, "medium", "OpenProcessToken", "OpenThreadToken",
     "LookupPrivilegeValueA", "LookupPrivilegeValueW", "RevertToSelf",
     "LsaOpenPolicy")
_add(CAT_SECURITY, "info", "GetUserNameA", "GetUserNameW",
     "CheckTokenMembership", "GetTokenInformation", "IsUserAnAdmin")

                                                                              
_add(CAT_CRYPTO, "high", "CryptEncrypt", "CryptDecrypt", "BCryptEncrypt",
     "BCryptDecrypt")
_add(CAT_CRYPTO, "medium", "CryptAcquireContextA", "CryptAcquireContextW",
     "CryptGenKey", "CryptDeriveKey", "CryptCreateHash", "CryptHashData",
     "CryptImportKey", "CryptExportKey", "CryptProtectData",
     "CryptUnprotectData", "CryptStringToBinaryA", "CryptStringToBinaryW",
     "CryptBinaryToStringA", "CryptBinaryToStringW",
     "BCryptOpenAlgorithmProvider", "BCryptGenerateKeyPair",
     "BCryptImportKeyPair", "BCryptGenRandom", "BCryptCreateHash",
     "BCryptHashData", "SystemFunction036")
_add(CAT_CRYPTO, "low", "CryptReleaseContext", "CryptDestroyKey",
     "CryptDestroyHash", "CryptGenRandom")
_add(CAT_CRYPTO, "info", "CryptGetHashParam", "BCryptCloseAlgorithmProvider",
     "BCryptDestroyKey", "CryptGetProvParam", "CryptQueryObject")

                                                                              
_add(CAT_GUI, "high", "SetWindowsHookExA", "SetWindowsHookExW",
     "GetAsyncKeyState")
_add(CAT_GUI, "medium", "GetKeyState", "GetKeyboardState", "GetWindowDC",
     "BitBlt", "CreateDIBSection", "OpenClipboard", "GetClipboardData",
     "SetClipboardData", "GetKeyboardLayout", "GetKeyboardLayoutList")
_add(CAT_GUI, "low", "FindWindowA", "FindWindowW", "FindWindowExA",
     "FindWindowExW", "EnumWindows", "PostMessageA", "PostMessageW",
     "SendMessageA", "SendMessageW", "MapVirtualKeyA", "MapVirtualKeyW",
     "ToAscii", "ToUnicode", "VkKeyScanA", "VkKeyScanW",
     "GetForegroundWindow", "SetForegroundWindow", "UnhookWindowsHookEx",
     "EmptyClipboard", "CloseClipboard", "CreateCompatibleDC",
     "CreateCompatibleBitmap", "SelectObject", "DeleteObject", "DeleteDC",
     "SetWindowLongA", "SetWindowLongW", "KillTimer", "GetDIBits")
_add(CAT_GUI, "info", "MessageBoxA", "MessageBoxW", "GetWindowTextA",
     "GetWindowTextW", "GetWindowTextLengthA", "GetWindowTextLengthW",
     "ShowWindow", "CallNextHookEx", "GetDesktopWindow", "GetDC",
     "ReleaseDC", "RegisterClassA", "RegisterClassW", "CreateWindowExA",
     "CreateWindowExW", "DefWindowProcA", "DefWindowProcW", "GetMessageA",
     "GetMessageW", "PeekMessageA", "PeekMessageW", "DispatchMessageA",
     "DispatchMessageW", "TranslateMessage", "SetTimer", "IsWindowVisible",
     "GetCursorPos", "GetWindowLongA", "GetWindowLongW")

                                                                              
_add(CAT_ANTI, "high", "IsDebuggerPresent", "CheckRemoteDebuggerPresent",
     "NtQueryInformationProcess", "NtSetInformationThread", "NtContinue")
_add(CAT_ANTI, "medium", "NtQuerySystemInformation", "NtQueryObject",
     "RtlAddVectoredExceptionHandler", "SetUnhandledExceptionFilter",
     "Wow64DisableWow64FsRedirection", "NtClose")
_add(CAT_ANTI, "low", "OutputDebugStringA", "OutputDebugStringW",
     "CreateWaitableTimerExW", "AddVectoredContinueHandler")
_add(CAT_ANTI, "info", "IsWow64Process", "GetTickCount", "GetTickCount64",
     "QueryPerformanceCounter", "GetLocalTime", "GetSystemTime",
     "GetSystemTimeAsFileTime")

                                                                              
_add(CAT_DYN, "high", "GetProcAddress", "LdrLoadDll", "LdrGetProcedureAddress")
_add(CAT_DYN, "medium", "LoadLibraryA", "LoadLibraryW")
_add(CAT_DYN, "low", "LoadLibraryExA", "LoadLibraryExW", "FreeLibrary",
     "GetModuleHandleA", "GetModuleHandleW", "GetModuleHandleExA",
     "GetModuleHandleExW", "FindResourceA", "FindResourceW",
     "FindResourceExA", "FindResourceExW", "LoadResource", "LockResource",
     "SizeofResource", "EnumResourceNamesA", "EnumResourceNamesW")

                                                                              
_add(CAT_INFO, "info", "GetComputerNameA", "GetComputerNameW",
     "GetVersionExA", "GetVersionExW", "VerifyVersionInfoA",
     "VerifyVersionInfoW", "VerSetConditionMask", "GetSystemInfo",
     "GlobalMemoryStatusEx", "GetDiskFreeSpaceA", "GetDiskFreeSpaceW",
     "GetDiskFreeSpaceExA", "GetDiskFreeSpaceExW", "GetLogicalDrives",
     "GetDriveTypeA", "GetDriveTypeW", "GetVolumeInformationA",
     "GetVolumeInformationW", "GetEnvironmentStringsA",
     "GetEnvironmentStringsW", "GetEnvironmentVariableA",
     "GetEnvironmentVariableW", "ExpandEnvironmentStringsA",
     "ExpandEnvironmentStringsW", "SHGetFolderPathA", "SHGetFolderPathW",
     "SHGetSpecialFolderPathA", "SHGetSpecialFolderPathW",
     "SHGetKnownFolderPath", "GetUserDefaultLangID", "GetUserDefaultLCID",
     "GetLocaleInfoA", "GetLocaleInfoW", "GetTimeZoneInformation",
     "GetCPInfo", "GetACP", "GetOEMCP", "GetSystemDirectoryA",
     "GetSystemDirectoryW", "GetWindowsDirectoryA", "GetWindowsDirectoryW",
     "GetProcessMemoryInfo", "EnumProcessModules", "GetBinaryTypeA",
     "GetBinaryTypeW")

                                                                              
_add(CAT_SERVICE, "high", "CreateServiceA", "CreateServiceW",
     "StartServiceA", "StartServiceW", "DeleteService")
_add(CAT_SERVICE, "medium", "OpenSCManagerA", "OpenSCManagerW",
     "OpenServiceA", "OpenServiceW", "ControlService")
_add(CAT_SERVICE, "low", "CloseServiceHandle")
_add(CAT_SERVICE, "info", "EnumServicesStatusA", "EnumServicesStatusW",
     "QueryServiceStatus", "QueryServiceConfigA", "QueryServiceConfigW")

                                                                              
_add(CAT_COM, "medium", "CoCreateInstance", "CoCreateInstanceEx",
     "CoInitializeSecurity", "CoSetProxyBlanket")
_add(CAT_COM, "low", "CoInitialize", "CoInitializeEx", "CoUninitialize",
     "OleInitialize", "OleUninitialize", "CoTaskMemAlloc", "CoTaskMemFree")
_add(CAT_COM, "info", "CLSIDFromProgID", "StringFromCLSID",
     "ProgIDFromCLSID")

                                                                              
_add(CAT_PROCESS, "high", "ShellExecuteA", "ShellExecuteW",
     "ShellExecuteExA", "ShellExecuteExW")

                                               
API_PREFIXES = (
    "get", "set", "create", "open", "close", "read", "write", "find",
    "enum", "nt", "zw", "rtl", "ldr", "reg", "crypt", "bcrypt", "shell",
    "url", "win", "http", "wsa", "internet", "virtual", "heap", "map",
    "load", "free", "delete", "add", "remove", "start", "stop", "init",
    "un", "is", "check", "draw", "send", "recv", "socket", "bind",
    "listen", "connect", "accept", "dispatch", "post", "sys", "global",
    "local", "lstr", "co", "ole", "imm", "sh", "tl", "ws", "ver", "wave",
    "dns", "path",
)


def classify_api(name, dll=""):
    """Return (category, subsystem, risk, proper_name_or_None)."""
    key = name.lower()
    entry = API_DB.get(key)
    if entry:
        cat = entry["cat"]
        risk = entry["risk"]
    else:
        cat = guess_category(key)
        risk = "info"
    dll_l = (dll or "").lower()
    subsystem = DLL_SUBSYSTEM.get(dll_l)
    if not subsystem:
        if dll_l:
            subsystem = "Module: %s" % dll
        else:
            subsystem = "Dynamically Resolved (no import DLL)"
    if entry:
        return cat, subsystem, risk, entry["name"]
    return cat, subsystem, risk, None


def guess_category(n):
    """Heuristic category guess for APIs not present in the knowledge base."""
    if n.startswith("reg"):
        return CAT_REGISTRY
    if any(k in n for k in ("filemapping", "mapviewof", "virtual", "heap",
                            "alloc", "rtlzero", "rtlfill", "rtlmove",
                            "rtlcopy", "decompress")):
        return CAT_MEMORY
    if "thread" in n or n.startswith("ntqueueapc"):
        return CAT_THREAD
    if any(k in n for k in ("sock", "inet", "http", "url", "ftp", "wsa",
                            "getaddrinfo", "gethostbyname", "ntoh", "hton",
                            "dnsquery")):
        return CAT_NETWORK
    if n in ("send", "recv", "bind", "listen", "accept", "select", "socket",
             "connect", "shutdown", "closesocket"):
        return CAT_NETWORK
    if any(k in n for k in ("crypt", "bcrypt", "ncrypt", "hash", "cert")):
        return CAT_CRYPTO
    if any(k in n for k in ("debug", "vectoredexception",
                            "unhandledexception")):
        return CAT_ANTI
    if any(k in n for k in ("token", "privilege")):
        return CAT_SECURITY
    if "service" in n or n.startswith("openscm"):
        return CAT_SERVICE
    if any(k in n for k in ("library", "procaddress", "module", "ldrload",
                            "resource")):
        return CAT_DYN
    if "process" in n:
        return CAT_PROCESS
    if any(k in n for k in ("file", "folder", "directory")):
        return CAT_FILE
    if any(k in n for k in ("mutex", "semaphore", "event", "wait",
                            "critical")):
        return CAT_SYNC
    if any(k in n for k in ("hook", "key", "keyboard", "clipboard", "window",
                            "cursor", "menu", "message", "gdi", "bitmap",
                            "dib", "paint", "dc")):
        return CAT_GUI
    if any(k in n for k in ("computername", "version", "systeminfo",
                            "memorystatus", "drive", "volume", "environment",
                            "locale", "timezone", "username")):
        return CAT_INFO
    if n.startswith(("co", "ole")) and "count" not in n:
        return CAT_COM
    return CAT_OTHER


                                                                             
                                   
                                                                             
def G(apis, minimum=1):
    return {"apis": [a.lower() for a in apis], "min": minimum}


BEHAVIOR_PATTERNS = [
    {
        "id": "dyn_api_resolution", "name": "Dynamic API Resolution",
        "severity": "medium",
        "desc": "API usage is hidden by resolving function pointers at "
                "runtime instead of using the static import table.",
        "chain": "LoadLibrary(A/W) -> GetProcAddress -> indirect call via pointer",
        "groups": [G(["loadlibrarya", "loadlibraryw", "loadlibraryexa",
                      "loadlibraryexw", "ldrload_dll"]),
                   G(["getprocaddress", "ldrgetprocedureaddress"])],
    },
    {
        "id": "classic_injection",
        "name": "Process Injection (CreateRemoteThread)",
        "severity": "critical",
        "desc": "Classic remote-code injection: memory is allocated inside a "
                "victim process, shellcode is written and a remote thread "
                "executes it.",
        "chain": "OpenProcess -> VirtualAllocEx(RWX) -> WriteProcessMemory -> "
                 "CreateRemoteThread",
        "groups": [G(["openprocess", "ntopenprocess"]),
                   G(["virtualallocex", "ntallocatevirtualmemoryex"]),
                   G(["writeprocessmemory", "ntwritevirtualmemory"]),
                   G(["createremotethread", "createremotethreadex",
                      "rtlcreateuserthread"])],
    },
    {
        "id": "apc_injection", "name": "APC Injection",
        "severity": "critical",
        "desc": "Code is injected by queuing a user APC to a thread of "
                "another process; it fires when the thread becomes alertable.",
        "chain": "OpenProcess -> VirtualAllocEx -> WriteProcessMemory -> "
                 "QueueUserAPC",
        "groups": [G(["queueuserapc", "queueuserapc2", "ntqueueapcthread"]),
                   G(["virtualallocex", "ntallocatevirtualmemoryex"]),
                   G(["writeprocessmemory", "ntwritevirtualmemory"])],
    },
    {
        "id": "hollowing", "name": "Process Hollowing (RunPE)",
        "severity": "critical",
        "desc": "A legitimate process is started suspended, its image is "
                "unmapped and replaced with malicious code before resume.",
        "chain": "CreateProcess(suspended) -> NtUnmapViewOfSection -> "
                 "WriteProcessMemory -> SetThreadContext -> ResumeThread",
        "groups": [G(["createprocessa", "createprocessw"]),
                   G(["ntunmapviewofsection", "zwunmapviewofsection"]),
                   G(["writeprocessmemory", "ntwritevirtualmemory"]),
                   G(["setthreadcontext", "resumethread", "ntresumethread",
                      "ntresumeprocess"])],
    },
    {
        "id": "thread_hijacking", "name": "Thread Hijacking",
        "severity": "high",
        "desc": "A thread is suspended, its register context (RIP) is "
                "redirected and resumed - classic code redirection.",
        "chain": "SuspendThread -> GetThreadContext -> SetThreadContext -> "
                 "ResumeThread",
        "groups": [G(["suspendthread", "ntsuspendprocess"]),
                   G(["setthreadcontext"]),
                   G(["resumethread", "ntresumethread", "ntresumeprocess"])],
    },
    {
        "id": "mem_stage", "name": "In-Memory Shellcode Staging",
        "severity": "high",
        "desc": "RWX memory is allocated, filled with a payload and "
                "re-protected - a common shellcode preparation sequence.",
        "chain": "VirtualAlloc(RWX) -> write payload -> VirtualProtect(RX) -> "
                 "execute",
        "groups": [G(["virtualalloc", "ntallocatevirtualmemory"]),
                   G(["virtualprotect", "ntprotectvirtualmemory"]),
                   G(["writeprocessmemory", "rtlmovememory", "rtlcopymemory",
                      "memcpy", "lstrcpyna", "lstrcpynw", "lstrcpya",
                      "lstrcpyw", "rtlfillmemory"])],
    },
    {
        "id": "resource_payload",
        "name": "Payload Extraction from Resources",
        "severity": "high",
        "desc": "Embedded resource blobs are loaded and staged into "
                "executable memory or written to disk - typical packed "
                "dropper behavior.",
        "chain": "FindResource -> LoadResource -> VirtualAlloc / CreateFile -> "
                 "stage payload",
        "groups": [G(["findresourcea", "findresourcew", "findresourceexa",
                      "findresourceexw"]),
                   G(["loadresource", "lockresource"]),
                   G(["virtualalloc", "virtualallocex", "createfilea",
                      "createfilew", "writefile"])],
    },
    {
        "id": "anti_debug", "name": "Anti-Debugging Checks",
        "severity": "high",
        "desc": "Debugger presence is probed so execution can alter its "
                "behavior or terminate - typical anti-analysis trick.",
        "chain": "IsDebuggerPresent / CheckRemoteDebuggerPresent / "
                 "NtQueryInformationProcess -> divergent control flow",
        "groups": [G(["isdebuggerpresent", "checkremotedebuggerpresent",
                      "ntqueryinformationprocess", "ntsetinformationthread",
                      "outputdebugstringa", "outputdebugstringw",
                      "ntqueryobject"], minimum=2)],
    },
    {
        "id": "anti_vm", "name": "Anti-VM / Sandbox Artifacts",
        "severity": "high",
        "desc": "Strings related to virtualization or sandbox tooling are "
                "referenced - possible sandbox evasion.",
        "chain": "Referenced VM/sandbox markers -> environment check -> "
                 "evade execution",
        "groups": [],
        "strings_any": ["vmware", "virtualbox", "vbox", "qemu", "xensource",
                        "sandboxie", "cuckoo", "prl_"],
    },
    {
        "id": "registry_persistence",
        "name": "Registry Persistence (Autorun Key)",
        "severity": "high",
        "desc": "A registry value is written under an autorun location so "
                "the payload relaunches at boot or logon.",
        "chain": "RegCreateKeyEx -> RegSetValueEx (..\\CurrentVersion\\Run) -> "
                 "auto-start",
        "groups": [G(["regsetvalueexa", "regsetvalueexw", "regcreatekeyexa",
                      "regcreatekeyexw"])],
        "strings_any": ["currentversion\\run", "currentversion\\runonce",
                        "currentversion\\explorer\\shell folders",
                        "policies\\explorer\\run"],
    },
    {
        "id": "sched_task", "name": "Scheduled Task Persistence",
        "severity": "medium",
        "desc": "A scheduled task is created or queried for periodic "
                "execution of the payload.",
        "chain": "schtasks /create -> periodic trigger -> payload relaunch",
        "groups": [],
        "strings_any": ["schtasks", "/create /tn"],
    },
    {
        "id": "net_beacon", "name": "Network Beacon / C2 Channel",
        "severity": "high",
        "desc": "Winsock or WinINet/WinHTTP is initialized and a channel to "
                "a remote host is established.",
        "chain": "WSAStartup / InternetOpen -> connect / InternetOpenUrl -> "
                 "send-recv loop",
        "groups": [G(["internetopena", "internetopenw", "winhttpopen",
                      "wsastartup", "socket", "wsasocketw"]),
                   G(["internetopenurla", "internetopenurlw", "winhttpconnect",
                      "connect", "httpsendrequesta", "httpsendrequestw",
                      "internetconnecta", "internetconnectw"]),
                   G(["send", "wsasend", "sendto", "internetreadfile",
                      "winhttpreaddata", "recv", "wsarecv"])],
    },
    {
        "id": "download_exec", "name": "Download & Execute",
        "severity": "critical",
        "desc": "A payload is fetched from the network and executed from "
                "memory or disk.",
        "chain": "URLDownloadToFile / InternetOpenUrl -> VirtualAlloc / "
                 "CreateFile -> CreateThread / LoadLibrary / WinExec",
        "groups": [G(["urldownloadtofilea", "urldownloadtofilew",
                      "internetopenurla", "internetopenurlw",
                      "winhttpreaddata", "internetreadfile"]),
                   G(["virtualalloc", "virtualallocex", "createfilea",
                      "createfilew", "loadlibrarya", "loadlibraryw",
                      "winexec", "shellopena", "shellopenexa",
                      "shellopenexw"])],
    },
    {
        "id": "powershell_exec", "name": "PowerShell Execution Artifacts",
        "severity": "high",
        "desc": "Strings indicate PowerShell is invoked, possibly hidden "
                "and encoded - common fileless technique.",
        "chain": "cmd / powershell -> -enc / IEX / DownloadString -> payload",
        "groups": [],
        "strings_any": ["powershell", "invoke-expression", "downloadstring",
                        "-w hidden", "-nop -w", "-enc"],
    },
    {
        "id": "wmi_exec", "name": "WMI-based Execution",
        "severity": "high",
        "desc": "WMI is used to spawn processes or query the system "
                "remotely or locally.",
        "chain": "select * from Win32_Process -> Create method -> child process",
        "groups": [],
        "strings_any": ["win32_process", "win32_service", "select * from win32_"],
    },
    {
        "id": "uac_bypass", "name": "UAC Bypass Indicators",
        "severity": "high",
        "desc": "Auto-elevation artifacts (fodhelper / computerdefaults / "
                "runas) referenced to rise above medium integrity.",
        "chain": "shell-open verb -> elevated helper process -> admin context",
        "groups": [],
        "strings_any": ["fodhelper", "computerdefaults", "runas", "icacles"],
    },
    {
        "id": "mbr_bootkit", "name": "Raw Disk / MBR Access",
        "severity": "critical",
        "desc": "Physical drive device paths are referenced - typical of "
                "MBR/VBR infection or destructive wiping.",
        "chain": "CreateFile(\\\\.\\PhysicalDrive0) -> WriteFile raw sectors",
        "groups": [],
        "strings_any": ["\\\\.\\physicaldrive", "\\device\\harddisk",
                        "\\device\\mountedstorage"],
    },
    {
        "id": "self_delete", "name": "Self-Deletion Command",
        "severity": "medium",
        "desc": "A cmd self-delete sequence removes the dropped executable "
                "after execution - anti-forensics.",
        "chain": "cmd.exe /c del -> timeout ping -> binary disappears",
        "groups": [],
        "strings_any": ["cmd.exe /c", "ping -n 3 > nul", "del /f", "del /q"],
    },
    {
        "id": "onion_c2", "name": "Tor / Onion Service Indicator",
        "severity": "medium",
        "desc": ".onion endpoints are referenced - C2 hidden behind the "
                "Tor network.",
        "chain": "SOCKS proxy -> .onion host -> hidden C2 channel",
        "groups": [],
        "strings_any": [".onion"],
    },
    {
        "id": "keylogger", "name": "Keylogging / Input Monitoring",
        "severity": "high",
        "desc": "Global hooks and keyboard-state APIs capture user "
                "keystrokes.",
        "chain": "SetWindowsHookEx(WH_KEYBOARD*) -> GetAsyncKeyState -> log "
                 "buffer",
        "groups": [G(["setwindowshookexa", "setwindowshookexw"]),
                   G(["getasynckeystate", "getkeystate", "getkeyboardstate",
                      "mapvirtualkeya", "mapvirtualkeyw", "getkeyboardlayout"])],
    },
    {
        "id": "screen_capture", "name": "Screen Capture",
        "severity": "medium",
        "desc": "Desktop or window content is copied into a bitmap - "
                "typical for spying or data exfiltration.",
        "chain": "GetDC / GetWindowDC -> BitBlt -> CreateDIBSection -> "
                 "store / send",
        "groups": [G(["getdc", "getwindowdc"]),
                   G(["bitblt"]),
                   G(["createdibsection", "getdibits"])],
        "min_groups": 2,
    },
    {
        "id": "token_priv",
        "name": "Token Manipulation / Privilege Escalation",
        "severity": "high",
        "desc": "Process token privileges (e.g. SeDebugPrivilege) are "
                "enumerated and adjusted.",
        "chain": "OpenProcessToken -> LookupPrivilegeValue -> "
                 "AdjustTokenPrivileges",
        "groups": [G(["openprocesstoken", "openthreadtoken"]),
                   G(["lookupprivilegevaluea", "lookupprivilegevaluew"]),
                   G(["adjusttokenprivileges", "settokeninformation"])],
    },
    {
        "id": "lsass_access", "name": "LSASS Credential Access Indicator",
        "severity": "critical",
        "desc": "A reference to LSASS combined with OpenProcess suggests "
                "preparation for credential dumping.",
        "chain": "OpenProcess(lsass.exe) -> duplicate handle / read memory -> "
                 "dump",
        "groups": [G(["openprocess", "ntopenprocess"])],
        "strings_any": ["lsass"],
    },
    {
        "id": "crypto_ops", "name": "Encryption / Crypto Operations",
        "severity": "medium",
        "desc": "CryptoAPI or CNG primitives are used to encrypt or "
                "decrypt data.",
        "chain": "CryptAcquireContext / BCryptOpenAlgorithmProvider -> key -> "
                 "encrypt-decrypt",
        "groups": [G(["cryptacquirecontexta", "cryptacquirecontextw",
                      "bcryptopenalgorithmprovider"]),
                   G(["cryptencrypt", "cryptdecrypt", "bcryptencrypt",
                      "bcryptdecrypt", "cryptderivekey"])],
    },
    {
        "id": "ransom_like", "name": "Ransomware-style File Manipulation",
        "severity": "critical",
        "desc": "Files are created/read, encrypted and originals removed - "
                "the classic ransomware triad.",
        "chain": "CreateFile -> CryptEncrypt -> WriteFile / DeleteFile / "
                 "MoveFileEx",
        "groups": [G(["cryptencrypt", "cryptdecrypt"]),
                   G(["createfilea", "createfilew"]),
                   G(["writefile", "deletefilea", "deletefilew", "movefilea",
                      "movefilew", "movefileexa", "movefileexw"])],
    },
    {
        "id": "clipboard_watch", "name": "Clipboard Monitoring",
        "severity": "medium",
        "desc": "Clipboard content is intercepted - often used to swap "
                "cryptocurrency addresses or collect secrets.",
        "chain": "OpenClipboard -> GetClipboardData -> capture / replace",
        "groups": [G(["openclipboard"]),
                   G(["getclipboarddata", "setclipboarddata"])],
    },
    {
        "id": "service_persist", "name": "Service-based Persistence",
        "severity": "high",
        "desc": "A Windows service is created and started for persistence, "
                "often with SYSTEM-level rights.",
        "chain": "OpenSCManager -> CreateService -> StartService",
        "groups": [G(["openscmanagera", "openscmanagerw"]),
                   G(["createservicea", "createservicew", "startservicea",
                      "startservicew"])],
    },
    {
        "id": "process_enum", "name": "Process Enumeration",
        "severity": "low",
        "desc": "Running processes are enumerated - used for victim "
                "selection, anti-analysis or watchdog loops.",
        "chain": "CreateToolhelp32Snapshot -> Process32First/Next -> filter",
        "groups": [G(["createtoolhelp32snapshot"]),
                   G(["process32firsta", "process32firstw"]),
                   G(["process32nexta", "process32nextw"])],
    },
    {
        "id": "mutex_singleton", "name": "Mutex-based Instance Guard",
        "severity": "low",
        "desc": "A named mutex guards against multiple instances of the "
                "payload running at the same time.",
        "chain": "CreateMutex -> ERROR_ALREADY_EXISTS -> exit or continue",
        "groups": [G(["createmutexa", "createmutexw", "openmutexa",
                      "openmutexw"])],
    },
    {
        "id": "sys_discovery", "name": "System Fingerprinting",
        "severity": "low",
        "desc": "Host details (name, version, drives, locale) are collected "
                "to fingerprint the machine or gate execution.",
        "chain": "GetComputerName / GetVersionEx / GetSystemInfo -> "
                 "profile host",
        "groups": [G(["getcomputernamea", "getcomputernamew", "getversionexa",
                      "getversionexw", "getsysteminfo",
                      "globalmemorystatusex", "getdiskfreespacea",
                      "getdiskfreespaceexa", "getdrivetypea",
                      "getlogicaldrives", "getvolumeinformationa",
                      "getvolumeinformationw", "getusernamea",
                      "getusernamew", "iswow64process"], minimum=3)],
    },
]

                                                                             
                                                                       
                                                                             
SUSPICIOUS_STRING_RULES = [
    ("Registry autorun key", "high",
     re.compile(r"currentversion\\run|currentversion\\runonce", re.I)),
    ("Credential dumping indicator", "critical",
     re.compile(r"lsass\.exe|mimikatz|sekurlsa|procdump", re.I)),
    ("Anti-VM / sandbox probe", "high",
     re.compile(r"vmware|virtualbox|vboxservice|qemu|sandboxie|cuckoo", re.I)),
    ("Base64 alphabet string", "medium",
     re.compile(r"^[A-Za-z0-9+/]{64}$|^[A-Za-z0-9\-_]{64}$")),
    ("Downloader artifact", "medium",
     re.compile(r"urldownloadtofile|urlmon\.dll|mshtml\.dll", re.I)),
    ("Build / author path leak", "low",
     re.compile(r"\\users\\[^\\]+\\(desktop|documents|source|repos)|\.pdb\b",
                re.I)),
    ("Pastebin drop", "medium",
     re.compile(r"pastebin|hastebin|pastee", re.I)),
    ("Debug string artifact", "low",
     re.compile(r"test mode|debug build|hello world", re.I)),
]

                        
URL_RE = re.compile(
    r"\b(?:https?|ftp)://[A-Za-z0-9\-\._~:/?#\[\]@!$&'()*+,;=%]{4,200}", re.I)
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
DOMAIN_RE = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9\-]*[a-z0-9])?)\."
    r"(?:xyz|top|tk|ml|ga|cf|pw|ru|su|cc|club|online|site|space|website|win|"
    r"download|stream|data|info|biz|com|net|org|io|me|tv|nl|se|no|de|uk|us|"
    r"eu|ir|ch|in|cn)\b", re.I)
RISKY_TLDS = {"xyz", "top", "tk", "ml", "ga", "cf", "pw", "ru", "su", "cc",
              "club", "online", "site", "space", "website", "win", "download",
              "stream", "data", "biz"}
BENIGN_DOMAINS = {
    "microsoft.com", "windows.com", "google.com", "apple.com", "adobe.com",
    "mozilla.org", "python.org", "kernel.org", "amazon.com", "live.com",
    "office.com", "msn.com", "bing.com", "verisign.com", "symantec.com",
    "mcafee.com", "kaspersky.com", "avast.com", "oracle.com", "ibm.com",
}


                                                                             
                                            
                                                                             
ATTCK_MAP = {
    "dyn_api_resolution": "T1106",
    "classic_injection": "T1055",
    "apc_injection": "T1055.004",
    "hollowing": "T1055.012",
    "thread_hijacking": "T1055.003",
    "mem_stage": "T1620",
    "resource_payload": "T1027",
    "anti_debug": "T1622",
    "anti_vm": "T1497",
    "registry_persistence": "T1547.001",
    "sched_task": "T1053.005",
    "net_beacon": "T1071",
    "download_exec": "T1105",
    "powershell_exec": "T1059.001",
    "wmi_exec": "T1047",
    "uac_bypass": "T1548.002",
    "mbr_bootkit": "T1542.003",
    "self_delete": "T1070.004",
    "onion_c2": "T1090.003",
    "keylogger": "T1056.001",
    "screen_capture": "T1113",
    "token_priv": "T1134",
    "lsass_access": "T1003.001",
    "crypto_ops": "T1027",
    "ransom_like": "T1486",
    "clipboard_watch": "T1115",
    "service_persist": "T1543.003",
    "process_enum": "T1057",
    "mutex_singleton": "",
    "sys_discovery": "T1082",
}

MITRE_NAMES = {
    "T1003.001": "LSASS Memory",
    "T1027": "Obfuscated Files or Information",
    "T1047": "Windows Management Instrumentation",
    "T1053.005": "Scheduled Task",
    "T1055": "Process Injection",
    "T1055.003": "Thread Execution Hijacking",
    "T1055.004": "Asynchronous Procedure Call",
    "T1055.012": "Process Hollowing",
    "T1056.001": "Keylogging",
    "T1057": "Process Discovery",
    "T1059.001": "PowerShell",
    "T1070.004": "File Deletion",
    "T1071": "Application Layer Protocol",
    "T1082": "System Information Discovery",
    "T1090.003": "Multi-hop Proxy",
    "T1105": "Ingress Tool Transfer",
    "T1106": "Native API",
    "T1113": "Screen Capture",
    "T1115": "Clipboard Data",
    "T1134": "Access Token Manipulation",
    "T1486": "Data Encrypted for Impact",
    "T1497": "Virtualization / Sandbox Evasion",
    "T1542.003": "Bootkit",
    "T1543.003": "Windows Service",
    "T1547.001": "Registry Run Keys / Startup Folder",
    "T1548.002": "Bypass User Account Control",
    "T1620": "Reflective Code Loading",
    "T1622": "Debugger Evasion",
}


def extract_iocs(strings, max_items=80):
    """Extract URLs / IPs / domains from an iterable of strings."""
    iocs, seen = [], set()

    def _add(t, v, tag):
        v = v.rstrip(").,;'\"")
        k = (t, v.lower())
        if k in seen:
            return
        seen.add(k)
        iocs.append({"type": t, "value": v, "tag": tag})

    for s in strings:
        for m in URL_RE.finditer(s):
            _add("url", m.group(0), "network indicator")
        for m in IP_RE.finditer(s):
            parts = m.group(0).split(".")
            try:
                octs = [int(p) for p in parts]
            except ValueError:
                continue
            if any(o > 255 for o in octs):
                continue
            ip = m.group(0)
            if ip.startswith("0.") or ip == "255.255.255.255":
                continue
            if (octs[0] == 10 or octs[:2] == [192, 168] or
                    (octs[0] == 172 and 16 <= octs[1] <= 31)):
                tag = "private range"
            elif octs[0] == 127:
                tag = "loopback"
            else:
                tag = "public"
            _add("ip", ip, tag)
        for m in DOMAIN_RE.finditer(s):
            d = m.group(0).lower()
            if d in BENIGN_DOMAINS:
                continue
            tld = d.rsplit(".", 1)[-1]
            _add("domain", d, "suspicious TLD" if tld in RISKY_TLDS
                 else "domain")
        if len(iocs) >= max_items:
            break
    return iocs[:max_items]


def scan_string_findings(strings, max_findings=40):
    """Match suspicious-string rules over (value, func) pairs."""
    findings, seen = [], set()
    for value, func in strings:
        for tag, sev, rx in SUSPICIOUS_STRING_RULES:
            try:
                if rx.search(value):
                    k = (tag, value.lower())
                    if k in seen:
                        continue
                    seen.add(k)
                    findings.append({
                        "tag": tag, "severity": sev,
                        "value": value[:160], "function": func,
                    })
                    break
            except Exception:
                continue
        if len(findings) >= max_findings:
            break
    return findings


def compute_risk(patterns, iocs, dyn_count):
    """Heuristic 0-100 risk score for the whole binary."""
    w = {"critical": 8, "high": 5, "medium": 2, "low": 1}
    s = sum(w.get(p["severity"], 1) for p in patterns)
    if iocs:
        s += 3
    if dyn_count:
        s += 3
    score = min(100, s)
    if score < 15:
        level = "Low"
    elif score < 35:
        level = "Medium"
    elif score < 60:
        level = "High"
    else:
        level = "Critical"
    return {"score": score, "level": level}


                                                                             
                          
                                                                             
MAX_TABLE_ROWS = 250
MAX_FUNC_LIST = 500
MAX_GRAPH_FUNCS = 16
MAX_GRAPH_APIS = 24


def new_result():
    return {
        "meta": {
            "tool": __tool__, "version": __version__,
            "file": "unknown", "md5": "", "arch": "",
            "ida_version": "", "generated": "", "seconds": 0,
            "dynamic_apis": 0,
            "author": AUTHOR_NAME,
            "github": AUTHOR_GITHUB,
            "telegram": AUTHOR_TELEGRAM,
        },
        "stats": {"functions": 0, "imports": 0, "patterns": 0, "categories": 0},
        "risk": {"score": 0, "level": "Low"},
        "imports": [],
        "dynamic_apis": [],
        "functions": [],
        "categories": [],
        "subsystems": [],
        "patterns": [],
        "iocs": [],
        "string_findings": [],
        "graph": {"nodes": [], "edges": [], "legend": []},
        "truncated": False,
    }


                                                                             
                                              
                                                                             
def _ida_info():
    meta = {}
    try:
        meta["file"] = ida_nalt.get_root_filename()
    except Exception:
        meta["file"] = os.path.basename(idc.get_input_file_path() or "unknown")
    try:
        md5 = ida_nalt.retrieve_input_file_md5()
        meta["md5"] = "".join("%02x" % b for b in md5) if md5 else ""
    except Exception:
        meta["md5"] = ""
    try:
        import ida_ida
        if ida_ida.inf_is_64bit():
            meta["arch"] = "x86_64 (64-bit)"
        else:
            meta["arch"] = "x86 (32-bit)"
    except Exception:
        meta["arch"] = ""
    try:
        meta["ida_version"] = "IDA %s" % ida_kernwin.get_kernel_version()
    except Exception:
        meta["ida_version"] = "IDA"
    return meta


def _log(fmt, *args):
    if IN_IDA:
        try:
            idaapi.msg("%s\n" % (fmt % args if args else fmt))
            return
        except Exception:
            pass
    print(fmt % args if args else fmt)


def _wait(msg):
    """Show the IDA progress dialog (no-op outside IDA)."""
    if IN_IDA:
        try:
            ida_kernwin.show_wait_box("H1**%s**\n" % __tool__ + msg)
        except Exception:
            pass


def _wait_upd(msg):
    if IN_IDA:
        try:
            ida_kernwin.replace_wait_box("H1**%s**\n" % __tool__ + msg)
        except Exception:
            pass


def _wait_hide():
    if IN_IDA:
        try:
            ida_kernwin.hide_wait_box()
        except Exception:
            pass


def collect_imports():
    """Enumerate static imports. Returns (imports_list, ea->name map)."""
    imports = []
    import_eas = {}

    qty = ida_nalt.get_import_module_qty()
    for i in range(qty):
        dll = ida_nalt.get_import_module_name(i) or "unknown.dll"

        def cb(ea, name, ordinal, _dll=dll):
            nm = name if name else ("ordinal_%s" % ordinal if ordinal
                                    else "sub_%X" % ea)
            key = nm.lower()
            import_eas[ea] = key
            if not any(im["name"].lower() == key for im in imports):
                cat, subsystem, risk, proper = classify_api(nm, _dll)
                imports.append({
                    "name": proper or nm,
                    "dll": _dll,
                    "category": cat,
                    "subsystem": subsystem,
                    "risk": risk,
                    "call_sites": 0,
                    "callers": 0,
                })
            return True

        ida_nalt.enum_import_names(i, cb)
    return imports, import_eas


def _demangle_short(name):
    try:
        d = ida_name.demangle_name(name, ida_name.MNG_SHORT_FORM)
        if d:
            return d.split("(")[0]
    except Exception:
        pass
    return name


def _read_string(ea):
    try:
        b = ida_nalt.get_strlit_contents(ea, -1, ida_nalt.STRTYPE_C)
        if b:
            s = b.decode("utf-8", "replace")
            if 3 <= len(s) <= 220 and all(31 < ord(c) < 127 or c == "\t"
                                          for c in s):
                return s
    except Exception:
        pass
    return None


def collect_all_strings(max_strings=4000):
    """Global string harvest with best-effort function attribution."""
    out = []
    try:
        slist = idautils.Strings()
        try:
            slist.setup(minlen=4, maxlen=250)
        except Exception:
            pass
        for s in slist:
            try:
                v = str(s)
            except Exception:
                continue
            if len(out) >= max_strings:
                break
            owner = ""
            try:
                for dr in idautils.DataRefsTo(s.ea):
                    f = ida_funcs.get_func(dr)
                    if f:
                        owner = idc.get_func_name(f.start_ea) or ""
                        break
            except Exception:
                pass
            out.append((v, owner))
    except Exception:
        pass
    return out


CAMEL_RE = re.compile(r"[a-z][A-Z]")


def _looks_like_api(s):
    if s.lower() in API_DB:
        return True
    if len(s) < 6 or len(s) > 64:
        return False
    if not re.match(r"^[A-Za-z][A-Za-z0-9_]+$", s):
        return False
    if CAMEL_RE.search(s):
        return True
    if s.lower().startswith(API_PREFIXES):
        return True
    return False


def scan_functions(import_eas, api_import_meta):
    """Walk every function, collect per-function API usage + strings."""
    functions = []
    total_funcs = 0
    api_sites = {}
    api_callers = {}
    dynamic = {}
    thunk_map = {}

    all_funcs = list(idautils.Functions())
    total_funcs = len(all_funcs)

                                                                              
    for fea in all_funcs:
        items = list(idautils.FuncItems(fea))
        if len(items) == 1:
            for xr in idautils.XrefsFrom(items[0], 0):
                if xr.to in import_eas:
                    thunk_map[fea] = import_eas[xr.to]
                    break

                                                                               
    for fea in all_funcs:
        f = ida_funcs.get_func(fea)
        if not f:
            continue
        is_thunk = bool(f.flags & ida_funcs.FUNC_THUNK) or fea in thunk_map
        fname = idc.get_func_name(fea) or ("sub_%X" % fea)
        fname = _demangle_short(fname)

        local_apis = {}
        strings = []
        for item in idautils.FuncItems(fea):
            for xr in idautils.XrefsFrom(item, 0):
                tgt = xr.to
                nm = import_eas.get(tgt)
                if nm is None:
                    nm = thunk_map.get(tgt)
                if nm and not is_thunk:
                    local_apis[nm] = local_apis.get(nm, 0) + 1
            if len(strings) < 60:
                for dr in idautils.DataRefsFrom(item):
                    if dr != item:
                        s = _read_string(dr)
                        if s:
                            strings.append(s)

                                          
        resolved_now = []
        if not is_thunk and (("getprocaddress" in local_apis) or
                             ("ldrgetprocedureaddress" in local_apis)):
            for s in strings:
                if _looks_like_api(s) and s.lower() not in local_apis:
                    resolved_now.append(s)
            for s in resolved_now:
                local_apis[s.lower()] = 1
            if resolved_now:
                dynamic[fea] = (fname, resolved_now)

        if local_apis:
            for a, cnt in local_apis.items():
                if a in api_import_meta or a in API_DB:
                    api_sites[a] = api_sites.get(a, 0) + cnt
                    api_callers.setdefault(a, set()).add(fea)

            functions.append({
                "ea": fea,
                "name": fname,
                "apis": local_apis,
                "strings": strings,
            })

    return total_funcs, functions, api_sites, api_callers, dynamic


def match_patterns(functions):
    """Return matched patterns across all scanned functions."""
    matched = []
    for pat in BEHAVIOR_PATTERNS:
        hits = []
        for fn in functions:
            if pattern_matches(pat, fn["apis"], fn["strings"]):
                hit_apis = pattern_hit_apis(pat, fn["apis"])
                hits.append({
                    "ea": fn["ea"],
                    "name": fn["name"],
                    "apis": hit_apis,
                })
        if hits:
            matched.append({
                "id": pat["id"],
                "name": pat["name"],
                "severity": pat["severity"],
                "attck": ATTCK_MAP.get(pat["id"], ""),
                "desc": pat["desc"],
                "chain": pat["chain"],
                "functions": hits,
            })
    matched.sort(key=lambda m: (SEV_ORDER.get(m["severity"], 9), m["name"]))
    return matched


def pattern_matches(pattern, func_apis, func_strings):
    api_set = set(func_apis)
    groups = pattern.get("groups") or []
    if groups:
        satisfied = 0
        for gspec in groups:
            hits = sum(1 for a in gspec["apis"] if a in api_set)
            if hits >= gspec.get("min", 1):
                satisfied += 1
        need = pattern.get("min_groups") or len(groups)
        if satisfied < need:
            return False
    sa = pattern.get("strings_any")
    if sa:
        joined = " ".join(func_strings).lower()
        if not any(s.lower() in joined for s in sa):
            return False
    if not groups and not sa:
        return False
    return True


def pattern_hit_apis(pattern, func_apis):
    api_set = set(func_apis)
    hits = []
    for gspec in pattern.get("groups") or []:
        for a in gspec["apis"]:
            if a in api_set:
                e = API_DB.get(a)
                hits.append(e["name"] if e else a)
    return sorted(set(hits))


def build_graph(functions, dyn_display=None):
    """Bipartite function->API graph, capped for readability."""
    dyn_display = dyn_display or {}
    if not functions:
        return {"nodes": [], "edges": [], "legend": []}

    scored = sorted(functions,
                    key=lambda f: (-len(f["apis"]), -sum(f["apis"].values())))
    funcs = scored[:MAX_GRAPH_FUNCS]

    api_weight = {}
    for fn in funcs:
        for a in fn["apis"]:
            api_weight[a] = api_weight.get(a, 0) + 1
    top_apis = sorted(api_weight.items(), key=lambda kv: (-kv[1], kv[0]))
    top_apis = top_apis[:MAX_GRAPH_APIS]
    api_set = set(a for a, _ in top_apis)

    nodes = []
    edges = []
    used_funcs = []
    for fn in funcs:
        rel = [a for a in fn["apis"] if a in api_set]
        if not rel:
            continue
        used_funcs.append(fn)
        for a in rel:
            edges.append({"s": "f_%X" % fn["ea"], "t": "a_%s" % a,
                          "w": fn["apis"][a]})

    legend_map = {}
    for a, w in top_apis:
        cat, _sub, _risk, proper = classify_api(a)
        if proper is None:
            proper = dyn_display.get(a, a)
        color = CAT_COLORS.get(cat, "#8a8a8a")
        legend_map.setdefault(cat, color)
        nodes.append({
            "id": "a_%s" % a, "label": proper or a, "type": "api",
            "cat": cat, "color": color, "w": w,
        })
    for fn in used_funcs:
        nodes.append({
            "id": "f_%X" % fn["ea"], "label": fn["name"], "type": "fn",
            "cat": "", "color": "#4b5563", "w": sum(fn["apis"].values()),
        })
    legend = [{"cat": c, "color": col,
               "count": sum(1 for n in nodes if n["cat"] == c)}
              for c, col in legend_map.items()]
    legend.sort(key=lambda x: -x["count"])
    return {"nodes": nodes, "edges": edges, "legend": legend}


                                                                             
                                              
                                                                             
def run_ida_analysis(output_dir=None, open_browser=False):
    t0 = time.time()
    res = new_result()
    res["meta"].update(_ida_info())

    _log("=" * 70)
    _log(" %s v%s - analyzing: %s", __tool__, __version__, res["meta"]["file"])
    _log(" Author: %s | GitHub: %s | Telegram: %s", AUTHOR_NAME,
         AUTHOR_GITHUB, AUTHOR_TELEGRAM)
    _log("=" * 70)

    _wait("Analyzing import table...")
    imports, import_eas = collect_imports()
    if not imports:
        _log("[!] No static imports found. The binary may be packed, or this "
             "is a raw/stripped file.")
        _log("    Dynamic resolution will still be attempted.")

    api_meta = {}
    for im in imports:
        api_meta[im["name"].lower()] = im

    _wait_upd("Scanning functions and call sites...")
    total_funcs, functions, api_sites, api_callers, dynamic = \
        scan_functions(import_eas, api_meta)

    for im in imports:
        k = im["name"].lower()
        im["call_sites"] = api_sites.get(k, 0)
        im["callers"] = len(api_callers.get(k, ()))

                                                                       
    dyn_display = {}
    for fea, (fname, names) in dynamic.items():
        for nm in names:
            dyn_display[nm.lower()] = nm
            cat, _sub, risk, proper = classify_api(nm)
            res["dynamic_apis"].append({
                "name": proper or nm,
                "category": cat,
                "risk": risk,
                "function": fname,
                "ea": "0x%08X" % fea,
            })

    res["stats"]["functions"] = total_funcs
    res["stats"]["imports"] = len(imports)
    res["imports"] = imports
    res["functions"] = [
        {
            "ea": "0x%08X" % fn["ea"],
            "name": fn["name"],
            "apis": sorted(fn["apis"].keys()),
            "call_sites": sum(fn["apis"].values()),
            "strings": fn["strings"][:20],
        }
        for fn in functions[:MAX_FUNC_LIST]
    ]
    if len(functions) > MAX_FUNC_LIST:
        res["truncated"] = True

                                       
    cat_count = {}
    sub_count = {}
    for im in imports:
        cat_count[im["category"]] = cat_count.get(im["category"], 0) + 1
        sub_count[im["subsystem"]] = sub_count.get(im["subsystem"], 0) + 1
    for d in res["dynamic_apis"]:
        cat_count[d["category"]] = cat_count.get(d["category"], 0) + 1
        sub_key = "Dynamically Resolved (no import DLL)"
        sub_count[sub_key] = sub_count.get(sub_key, 0) + 1
    res["categories"] = sorted(
        [{"name": c, "count": n} for c, n in cat_count.items()],
        key=lambda x: -x["count"])
    res["subsystems"] = sorted(
        [{"name": s, "count": n} for s, n in sub_count.items()],
        key=lambda x: -x["count"])

                         
    _wait_upd("Matching suspicious behavior patterns...")
    res["patterns"] = match_patterns(functions)
    res["stats"]["patterns"] = len(res["patterns"])
    res["stats"]["categories"] = len(res["categories"])
    res["meta"]["dynamic_apis"] = len(res["dynamic_apis"])

                                                                       
    _wait_upd("Extracting IOCs and suspicious strings...")
    gstrings = collect_all_strings()
    pool = []
    pool.extend(gstrings)
    for fn in functions:
        for s in fn["strings"]:
            pool.append((s, fn["name"]))
    res["iocs"] = extract_iocs([v for v, _f in pool])
    res["string_findings"] = scan_string_findings(pool)
    res["risk"] = compute_risk(res["patterns"], res["iocs"],
                               len(res["dynamic_apis"]))

    res["graph"] = build_graph(functions, dyn_display)
    _wait_hide()

    res["meta"]["seconds"] = round(time.time() - t0, 2)
    res["meta"]["generated"] = datetime.datetime.now().strftime(
        "%Y-%m-%d %H:%M:%S")

                                              
    if output_dir is None:
        try:
            output_dir = os.path.dirname(idc.get_idb_path()) or os.getcwd()
        except Exception:
            output_dir = os.getcwd()
    if not os.path.isdir(output_dir):
        output_dir = os.getcwd()

    paths = write_reports(res, output_dir)
    _log("-" * 70)
    _log(" Functions analyzed : %d", res["stats"]["functions"])
    _log(" Static imports     : %d", res["stats"]["imports"])
    _log(" Dynamic APIs       : %d", res["meta"]["dynamic_apis"])
    _log(" Categories         : %d", res["stats"]["categories"])
    _log(" Suspicious patterns: %d", res["stats"]["patterns"])
    for p in res["patterns"]:
        _log("   [%-8s] %s  (%d function(s))",
             SEV_LABEL[p["severity"]], p["name"], len(p["functions"]))
    _log(" IOCs extracted     : %d (URL/IP/domain)", len(res["iocs"]))
    _log(" String findings    : %d", len(res["string_findings"]))
    _log(" Risk score         : %d/100 (%s)", res["risk"]["score"],
         res["risk"]["level"])
    _log("-" * 70)
    for label, path in paths:
        _log(" [+] %s -> %s", label, path)
    _log("=" * 70)

    try:
        msg = ("%s v%s\n\nFile: %s\n\nFunctions: %d    Imports: %d\n"
               "Categories: %d    Patterns: %d\n"
               "IOCs: %d    Risk: %d/100 (%s)\n\nReports written to:\n%s" % (
                   __tool__, __version__, res["meta"]["file"],
                   res["stats"]["functions"], res["stats"]["imports"],
                   res["stats"]["categories"], res["stats"]["patterns"],
                   len(res["iocs"]), res["risk"]["score"],
                   res["risk"]["level"],
                   "\n".join(p for _l, p in paths)))
        ida_kernwin.info(msg)
    except Exception:
        pass

    if open_browser:
        try:
            html_path = [p for l, p in paths if l.startswith("HTML")]
            if html_path and hasattr(os, "startfile"):
                os.startfile(html_path[0])
        except Exception:
            pass
    return res


                                                                             
                                          
                                                                             
def esc(s):
    if _html:
        return _html.escape(str(s), quote=True)
    return (str(s).replace("&", "&amp;").replace("<", "&lt;")
            .replace(">", "&gt;"))


def write_reports(res, out_dir):
    paths = []
    base = os.path.join(out_dir, "WinAPI_Behavior_Report")
    html_path = base + ".html"
    json_path = base + ".json"
    csv_path = base + ".csv"
    md_path = base + "_Summary.md"
    dot_path = os.path.join(out_dir, "WinAPI_Call_Graph.dot")

    with open(html_path, "w", encoding="utf-8") as f:
        f.write(build_html(res))
    paths.append(("HTML dashboard", html_path))

    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(res, f, ensure_ascii=False, indent=2, default=str)
    paths.append(("JSON results", json_path))

    write_csv(res, csv_path)
    paths.append(("CSV inventory", csv_path))

    with open(md_path, "w", encoding="utf-8") as f:
        f.write(build_md(res))
    paths.append(("Markdown summary", md_path))

    write_dot(res, dot_path)
    paths.append(("Graphviz DOT", dot_path))
    return paths


def write_csv(res, path):
    with open(path, "w", encoding="utf-8-sig", newline="") as f:
        w = csv.writer(f)
        w.writerow(["Type", "API", "DLL", "Category", "Subsystem", "Risk",
                    "CallSites", "Callers"])
        for im in res["imports"]:
            w.writerow(["Static import", im["name"], im["dll"],
                        im["category"], im["subsystem"], im["risk"],
                        im["call_sites"], im["callers"]])
        for d in res["dynamic_apis"]:
            w.writerow(["Dynamic (GetProcAddress)", d["name"], "-",
                        d["category"], "Dynamically Resolved", d["risk"],
                        "-", d["function"]])


def write_dot(res, path):
    g = res["graph"]
    lines = [
        "/* %s v%s | Author: %s | GitHub: %s | Telegram: %s */"
        % (__tool__, __version__, AUTHOR_NAME, AUTHOR_GITHUB,
           AUTHOR_TELEGRAM),
        "digraph WinAPIBehavior {",
        "  rankdir=LR;",
        '  graph [bgcolor="#0a0a0a", fontname="Consolas"];',
        '  node [style=filled, fontname="Consolas", fontsize=10, '
        'fontcolor="#e5e7eb"];',
        '  edge [color="#4a5a6a"];',
    ]
    for n in g["nodes"]:
        shape = "box" if n["type"] == "fn" else "ellipse"
        lines.append('  "%s" [label="%s", shape=%s, fillcolor="%s"];' % (
            n["id"], esc(n["label"]).replace('"', "'"), shape, n["color"]))
    for e in g["edges"]:
        lines.append('  "%s" -> "%s";' % (e["s"], e["t"]))
    lines.append("}")
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))


def build_md(res):
    """Quick markdown triage summary."""
    st = res["stats"]
    meta = res["meta"]
    risk = res["risk"]
    L = []
    L.append("# WinAPI Behavior Mapper - Summary")
    L.append("")
    L.append("- **File:** %s" % meta.get("file", "-"))
    L.append("- **MD5:** %s" % (meta.get("md5", "") or "-"))
    L.append("- **Arch:** %s    **IDA:** %s" % (
        meta.get("arch", "-"), meta.get("ida_version", "-")))
    L.append("- **Generated:** %s" % meta.get("generated", "-"))
    L.append("")
    L.append("## Risk score: %d/100 (%s)" % (risk["score"], risk["level"]))
    L.append("")
    L.append("| Metric | Value |")
    L.append("|---|---|")
    L.append("| Analyzed functions | %d |" % st["functions"])
    L.append("| Imported APIs | %d |" % st["imports"])
    L.append("| Dynamically resolved APIs | %d |" % meta.get("dynamic_apis", 0))
    L.append("| Behavior patterns | %d |" % st["patterns"])
    L.append("| API categories | %d |" % st["categories"])
    L.append("| IOCs (URL/IP/domain) | %d |" % len(res["iocs"]))
    L.append("")
    if res["patterns"]:
        L.append("## Suspicious behavior chains")
        L.append("")
        L.append("| Severity | Pattern | Functions |")
        L.append("|---|---|---|")
        for p in res["patterns"]:
            f0 = ", ".join(f["name"] for f in p["functions"][:3])
            extra = ""
            if len(p["functions"]) > 3:
                extra = " (+%d)" % (len(p["functions"]) - 3)
            L.append("| %s | %s | %s%s |" % (
                p["severity"].upper(), p["name"], f0, extra))
        L.append("")
    if res["iocs"]:
        L.append("## Extracted IOCs")
        L.append("")
        for i in res["iocs"][:20]:
            L.append("- `[%s]` %s (%s)" % (i["type"], i["value"], i["tag"]))
        L.append("")
    L.append("---")
    L.append("Generated by WinAPI Behavior Mapper v%s (IDAPython). "
             "For defensive research only." % __version__)
    L.append("")
    L.append("Author: **%s** | GitHub: %s | Telegram: %s"
             % (AUTHOR_NAME, AUTHOR_GITHUB, AUTHOR_TELEGRAM))
    return "\n".join(L)


                                                                             
                                             
                                                                             
HTML_TEMPLATE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>WinAPI Behavior Mapper - Report</title>
<style>
:root{--bg:#020202;--card:#0a0a0a;--line:#1e1e1e;--tx:#f3f4f6;--mut:#9ca3af;
--dim:#6b7280;--green:#34d399}
*{box-sizing:border-box;margin:0;padding:0}
html,body{background:var(--bg);color:var(--tx);
font-family:'Segoe UI',system-ui,-apple-system,Arial,sans-serif}
body{min-height:100vh;display:flex;flex-direction:column;padding:26px 12px 0}
.wrap{width:100%;max-width:1120px;margin:0 auto;background:var(--card);
border:1px solid var(--line);border-radius:14px;padding:24px 26px 28px}
header{display:flex;justify-content:space-between;align-items:flex-start;
gap:12px;flex-wrap:wrap}
.badges{display:flex;flex-direction:column;gap:8px;align-items:flex-start}
.badge{display:inline-flex;align-items:center;gap:8px;
border:1px solid #14532d;background:rgba(52,211,153,.08);color:var(--green);
font-size:12px;padding:6px 13px;border-radius:999px;white-space:nowrap}
.badge .dot{width:7px;height:7px;background:var(--green);border-radius:50%}
.badge.risk-Low{border-color:#14532d;color:#34d399;background:rgba(52,211,153,.08)}
.badge.risk-Medium{border-color:#78350f;color:#fbbf24;background:rgba(251,191,36,.08)}
.badge.risk-High{border-color:#9a3412;color:#fb923c;background:rgba(251,146,60,.08)}
.badge.risk-Critical{border-color:#7f1d1d;color:#f87171;background:rgba(248,113,113,.09)}
.hgroup{text-align:right;margin-left:auto}
h1{font-size:24px;font-weight:700;letter-spacing:.2px}
.sub{color:var(--mut);font-size:12px;margin-top:5px;line-height:1.5}
.stats{display:grid;grid-template-columns:repeat(2,1fr);gap:28px 12px;
margin:34px 0 6px}
@media(min-width:720px){.stats{grid-template-columns:repeat(4,1fr)}}
.stat{text-align:center}
.stat .n{font-size:32px;font-weight:600;line-height:1}
.stat .l{color:var(--mut);font-size:13px;margin-top:8px}
section{margin-top:34px}
h2{font-size:17px;font-weight:600;text-align:right;margin-bottom:16px}
.cat{margin-bottom:18px}
.cat .row{display:flex;justify-content:space-between;align-items:baseline;
margin-bottom:7px;gap:10px}
.cat .cnt{color:var(--dim);font-size:12px;white-space:nowrap}
.cat .nm{color:var(--tx);font-size:13.5px;text-align:right}
.track{height:6px;background:#181818;border-radius:4px;overflow:hidden}
.fill{height:100%;border-radius:4px}
.chips{display:flex;flex-wrap:wrap;gap:8px}
.chip-s{font-size:11px;color:#c3cbd6;border:1px solid #262626;
background:#101010;padding:5px 11px;border-radius:999px}
.chip-s b{color:var(--tx);font-weight:600}
.ioc{display:inline-flex;align-items:center;gap:7px;font-size:12px;
border:1px solid #262626;background:#101010;color:#dbe2ea;
padding:6px 12px;border-radius:8px;direction:ltr;
font-family:Consolas,monospace}
.ioc .t{font-size:9.5px;text-transform:uppercase;letter-spacing:.5px;
color:#7dd3c8;border:1px solid #134e4a;padding:2px 7px;border-radius:999px}
.search{width:100%;background:#101010;border:1px solid #262626;
color:var(--tx);border-radius:8px;padding:9px 13px;font-size:12.5px;
margin-bottom:12px;outline:none}
.search:focus{border-color:#3a3a3a}
.tblwrap{max-height:440px;overflow-y:auto;border:1px solid #151515;
border-radius:8px}
.tblwrap::-webkit-scrollbar{width:9px}
.tblwrap::-webkit-scrollbar-thumb{background:#262626;border-radius:5px}
.tblwrap::-webkit-scrollbar-track{background:#0d0d0d}
table{width:100%;border-collapse:collapse;font-size:13px}
th{color:var(--mut);font-weight:600;font-size:12.5px;text-align:left;
padding:11px 12px;border-bottom:1px solid var(--line);position:sticky;
top:0;background:#0d0d0d;z-index:2}
th.r,td.r{text-align:right}
td{padding:11px 12px;border-bottom:1px solid #141414;color:#d7dbe2;
white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:210px}
tr:last-child td{border-bottom:none}
tr:hover td{background:#101010}
.rchip{font-size:10px;text-transform:uppercase;letter-spacing:.5px;
padding:3px 9px;border-radius:999px;font-weight:700}
.rchip.high,.schip.high{color:#f87171;border:1px solid #7f1d1d;
background:rgba(248,113,113,.07)}
.rchip.medium,.schip.medium{color:#fbbf24;border:1px solid #78350f;
background:rgba(251,191,36,.07)}
.rchip.low,.schip.low{color:#9ca3af;border:1px solid #374151;
background:rgba(156,163,175,.07)}
.rchip.info,.schip.info{color:#64748b;border:1px solid #2b3648;
background:rgba(100,116,139,.09)}
.rchip.critical,.schip.critical{color:#ef4444;border:1px solid #7f1d1d;
background:rgba(239,68,68,.1)}
.pat{border:1px solid var(--line);border-left:3px solid var(--sev,#64748b);
background:#0d0d0d;border-radius:10px;padding:14px 16px;margin-bottom:12px}
.pat .top{display:flex;gap:10px;align-items:center;justify-content:space-between;
flex-wrap:wrap}
.pat h3{font-size:14px;font-weight:600}
.schip{font-size:10px;letter-spacing:.6px;padding:3px 10px;border-radius:999px;
font-weight:700}
.pat .desc{color:#9aa3af;font-size:12.5px;margin-top:8px;line-height:1.55}
.chain{font-family:Consolas,'Courier New',monospace;font-size:12px;
color:#c3cbd6;margin-top:9px;background:#101010;border:1px solid #1c1c1c;
border-radius:6px;padding:8px 11px;direction:ltr;text-align:left;
word-break:break-word;line-height:1.7}
.fns{margin-top:9px;font-family:Consolas,monospace;font-size:11px;
color:#8a93a0;line-height:1.8;direction:ltr;text-align:left}
.fns .f{color:#aab3bf}
.empty{color:var(--dim);font-size:13px;border:1px dashed #262626;
border-radius:8px;padding:18px;text-align:center}
.gsub{font-size:11px;font-weight:400;color:var(--dim)}
.gwrap{border:1px solid #202936;border-radius:12px;overflow:hidden;
position:relative;background:radial-gradient(ellipse at 50% 45%,#101722 0%,#070b11 58%,#05070a 100%)}
.gmeta{display:flex;justify-content:space-between;align-items:center;padding:9px 13px;
color:#7f8da0;font:10px Consolas,monospace;border-bottom:1px solid #1b2531;letter-spacing:.2px}
.gmeta i{display:inline-block;width:7px;height:7px;margin:0 4px 0 9px}
.api-key{border-radius:50%;background:#60a5fa}.fn-key{border-radius:2px;background:#64748b}
#gc{display:block;width:100%;height:620px;cursor:grab;touch-action:none}
#gc.dragging{cursor:grabbing}
.gbar{display:flex;gap:8px;align-items:center;justify-content:space-between;
padding:9px 12px;border-top:1px solid var(--line);flex-wrap:wrap}
.gbar .hint{color:var(--dim);font-size:11px}
.gbtn{background:#111923;color:#cbd5e1;border:1px solid #2a394b;
font-size:11.5px;padding:6px 13px;border-radius:7px;cursor:pointer;transition:background .15s,border-color .15s}
.gbtn:hover{background:#1c1c1c}
.gbtn.active{background:#172b43;border-color:#3974b8;color:#dbeafe}
.gsearch{background:#101010;color:#e5e7eb;border:1px solid #2a2a2a;
font-size:11.5px;padding:6px 12px;border-radius:7px;width:250px;max-width:46vw;
outline:none;font-family:inherit}
.gsearch:focus{border-color:#3d6db0}
.achip{display:inline-block;font-size:10px;padding:3px 9px;border-radius:999px;
border:1px solid #4c3a6e;background:#171225;color:#b39ddb;font-weight:700;
letter-spacing:.3px;white-space:nowrap}
.chips-r{display:inline-flex;gap:6px;align-items:center;flex-wrap:wrap}
.legend{display:flex;flex-wrap:wrap;gap:7px;padding:10px 12px 12px;
border-top:1px solid var(--line)}
.lg{display:inline-flex;align-items:center;gap:6px;font-size:11px;
color:#aab7c7;cursor:pointer;user-select:none;padding:4px 9px;
border:1px solid #263241;border-radius:999px;background:#0b1119;transition:opacity .15s,border-color .15s}
.lg:hover{border-color:#526b89}
.lg .sw{width:10px;height:10px;border-radius:3px}
.lg.off{opacity:.3}
.tip{position:absolute;pointer-events:none;background:#141414;
border:1px solid #2e2e2e;color:#e5e7eb;font-size:11px;padding:7px 10px;
border-radius:7px;display:none;z-index:5;max-width:280px;line-height:1.5;
box-shadow:0 4px 16px rgba(0,0,0,.5)}
.gempty{padding:40px;text-align:center;color:var(--dim);font-size:13px}
.note{color:var(--dim);font-size:11.5px;margin-top:10px;line-height:1.6}
footer{margin-top:auto;padding:24px 10px 18px;text-align:center;
color:#5b6470;font-size:11.5px;line-height:1.7}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="badges">
      <span class="badge"><span class="dot"></span>Analysis Complete</span>
      <span class="badge risk-__RISKLEVEL__">Risk Score: __RISKSCORE__/100 - __RISKLEVEL__</span>
    </div>
    <div class="hgroup">
      <h1>WinAPI Behavior Mapper</h1>
      <div class="sub">__SUBTITLE__</div>
    </div>
  </header>

  <div class="stats">__STATS__</div>

  <section>
    <h2>Detected Categories</h2>
    __CATS__
  </section>

  <section>
    <h2>Windows Subsystems</h2>
    __SUBSYS__
  </section>

  <section>
    <h2>Suspicious Behavior Chains</h2>
    __PATTERNS__
  </section>

  __MITRESECTION__

  <section>
    <h2>API Relationship Graph <span class="gsub">· compact view, up to 40 nodes</span></h2>
    <div class="gwrap" id="gwrap">
      <div class="gmeta"><span id="g-count">0 nodes · 0 links</span><span>API <i class="api-key"></i> Function <i class="fn-key"></i></span></div>
      <canvas id="gc"></canvas>
      <div class="tip" id="tip"></div>
      <div class="legend" id="legend"></div>
      <div class="gbar">
        <input id="gsearch" class="gsearch" type="text"
               placeholder="Search node (e.g. VirtualAlloc)... Enter = next">
        <span class="hint">Drag: move · Wheel: zoom · Hover: isolate links · Double-click: fit</span>
        <span>
          <button class="gbtn active" id="btn-labels">Labels</button>
          <button class="gbtn" id="btn-fit">Fit view</button>
          <button class="gbtn" id="btn-sim">Re-run layout</button>
          <button class="gbtn" id="btn-png">Save PNG</button>
        </span>
      </div>
    </div>
  </section>

  __IOCSECTION__

  __STRSECTION__

  <section>
    <h2>Detected APIs</h2>
    <input class="search" id="api-search" type="text"
           placeholder="Filter APIs... (e.g. virtual, registry, ws2_32, high)">
    <div class="tblwrap">
      <table id="api-table">
        <thead><tr>
          <th>Category</th><th class="r">API</th><th>Subsystem / DLL</th>
          <th>Risk</th><th class="r">Calls</th>
        </tr></thead>
        <tbody>__TABLE__</tbody>
      </table>
    </div>
    __NOTE__
  </section>
</div>
<footer>__FOOTER__</footer>
<script>window.__GRAPH_DATA__ = __GRAPH_JSON__;</script>
<script>
"use strict";
(function(){
var bi=document.getElementById('btn-copy-ioc');
if(bi){var doneCopy=function(){
    var d=document.getElementById('copy-done');
    if(d){d.style.display='inline';
      setTimeout(function(){d.style.display='none';},1800);}
    bi.textContent='Copied \u2713';
    setTimeout(function(){bi.textContent='Copy all IOCs';},1800);
  };
  var fallbackCopy=function(txt){
    var ta=document.createElement('textarea');
    ta.value=txt;ta.style.position='fixed';ta.style.opacity='0';
    document.body.appendChild(ta);ta.select();
    try{document.execCommand('copy');doneCopy();}catch(e){}
    document.body.removeChild(ta);
  };
  bi.addEventListener('click',function(){
    var src=document.getElementById('ioc-list');
    if(!src)return;
    var txt=src.textContent;
    if(navigator.clipboard&&navigator.clipboard.writeText){
      navigator.clipboard.writeText(txt).then(doneCopy,function(){
        fallbackCopy(txt);});
    }else{fallbackCopy(txt);}
  });
}

var si=document.getElementById('api-search');
if(si){si.addEventListener('input',function(){
  var q=si.value.toLowerCase();
  var rows=document.querySelectorAll('#api-table tbody tr');
  for(var i=0;i<rows.length;i++){
    rows[i].style.display=rows[i].textContent.toLowerCase().indexOf(q)!==-1?'':'none';
  }
});}

try{
var DATA=window.__GRAPH_DATA__||{nodes:[],edges:[],legend:[]};
var canvas=document.getElementById('gc');
var wrap=document.getElementById('gwrap');
var tip=document.getElementById('tip');
if(!DATA.nodes.length){
  canvas.style.display='none';
  var d0=document.createElement('div');d0.className='gempty';
  d0.textContent='No graph data available for this binary.';
  wrap.insertBefore(d0,wrap.firstChild);
}else{
  var ctx=canvas.getContext('2d');
  var W=0,H=620;
  var labelsOn=true;

  var nodes=DATA.nodes.map(function(n,i){
    return {i:i,id:n.id,label:n.label,type:n.type,cat:n.cat||'',
      color:n.color||'#8a8a8a',w:n.w||1,
      r:(n.type==='api'?(4.5+Math.min(n.w||1,14)*0.6):3.6),
      x:0,y:0,vx:0,vy:0,cx:0,cy:0,hidden:false};
  });
  var byId={};nodes.forEach(function(n){byId[n.id]=n;});
  var edges=[];
  DATA.edges.forEach(function(e,i){
    var a=byId[e.s],b=byId[e.t];
    if(a&&b)edges.push({a:a,b:b,hidden:false,w:e.w||1,
      curv:(i%2?1:-1)*(0.10+((i*0.017)%0.08))});
  });
  var countEl=document.getElementById('g-count');
  if(countEl)countEl.textContent=nodes.length+' nodes · '+edges.length+' links';
  var adj=nodes.map(function(){return [];});
  edges.forEach(function(e){adj[e.a.i].push(e);adj[e.b.i].push(e);});

  var cats=(DATA.legend||[]).map(function(l){return l.cat;});
  var catCenter={};
  cats.forEach(function(c,i){
    var ang=i*2*Math.PI/Math.max(cats.length,1);
    catCenter[c]={x:Math.cos(ang)*200,y:Math.sin(ang)*170};
  });

  function seedLayout(){
    var fnNodes=nodes.filter(function(n){return n.type==='fn';});
    var apiNodes=nodes.filter(function(n){return n.type==='api';});
    var grouped={};
    var catOrder=[];
    apiNodes.forEach(function(n){
      if(!grouped[n.cat]){grouped[n.cat]=[];catOrder.push(n.cat);}
      grouped[n.cat].push(n);
    });
    catOrder.sort(function(a,b){return (grouped[b].length-grouped[a].length)||a.localeCompare(b);});

    var top=-300,bottom=300;
    fnNodes.sort(function(a,b){return b.w-a.w||a.label.localeCompare(b.label);});
    fnNodes.forEach(function(n,i){
      var step=fnNodes.length>1?(bottom-top)/(fnNodes.length-1):0;
      n.x=-390;
      n.y=fnNodes.length>1?top+i*step:0;
      n.cx=n.x;n.cy=n.y;n.vx=0;n.vy=0;
    });

    catOrder.forEach(function(cat,ci){
      var list=grouped[cat].sort(function(a,b){return b.w-a.w||a.label.localeCompare(b.label);});
      var x=-40+ci*205;
      list.forEach(function(n,i){
        var step=list.length>1?(bottom-top)/(list.length-1):0;
        n.x=x;
        n.y=list.length>1?top+i*step:0;
        n.cx=n.x;n.cy=n.y;n.vx=0;n.vy=0;
      });
    });
  }

  var hiddenCats={};
  function applyFilters(){
    nodes.forEach(function(n){n.hidden=(n.type==='api'&&hiddenCats[n.cat]);});
    edges.forEach(function(e){e.hidden=(e.a.hidden||e.b.hidden);});
    nodes.forEach(function(n){if(n.type==='fn')n.hidden=true;});
    edges.forEach(function(e){if(!e.hidden){e.a.hidden=false;e.b.hidden=false;}});
    alpha=0.3;
  }
  var lg=document.getElementById('legend');
  var legendHover=null;
  (DATA.legend||[]).forEach(function(l){
    var el=document.createElement('span');el.className='lg';
    el.innerHTML='<span class="sw" style="background:'+l.color+'"></span>'+
      l.cat+' ('+l.count+')';
    el.addEventListener('mouseenter',function(){legendHover=l.cat;draw();});
    el.addEventListener('mouseleave',function(){legendHover=null;draw();});
    el.addEventListener('click',function(){
      hiddenCats[l.cat]=!hiddenCats[l.cat];
      el.classList.toggle('off',!!hiddenCats[l.cat]);
      hoverN=null;
      applyFilters();fit();draw();
    });
    lg.appendChild(el);
  });

  function resize(){
    var dpr=window.devicePixelRatio||1;
    W=wrap.clientWidth;
    canvas.width=W*dpr;canvas.height=H*dpr;
    canvas.style.height=H+'px';
    ctx.setTransform(dpr,0,0,dpr,0,0);
  }
  window.addEventListener('resize',function(){resize();fit();draw();});

  var k=1,ox=0,oy=0,alpha=1,drag=null,panning=false,mx=0,my=0,hoverN=null,
      neigh=null,searchTerm='',searchSet=null,matches=[],mi=0;

  function toWorld(cx,cy){var r=canvas.getBoundingClientRect();
    return {x:(cx-r.left-ox)/k,y:(cy-r.top-oy)/k};}

  function computeNeighborhood(n){
    var s=new Set();
    if(!n)return s;
    s.add(n);
    for(var i=0;i<adj[n.i].length;i++){
      var e=adj[n.i][i];
      s.add(e.a);s.add(e.b);
    }
    return s;
  }

  function tick(){
    if(alpha<0.004)return;
    var i,j,n1,n2,dx,dy,d2,f,d,e;
    for(i=0;i<nodes.length;i++){n1=nodes[i];if(n1.hidden)continue;
      for(j=i+1;j<nodes.length;j++){n2=nodes[j];if(n2.hidden)continue;
        dx=n2.x-n1.x;dy=n2.y-n1.y;d2=dx*dx+dy*dy+0.02;
        if(d2>110000)continue;
        f=1050/d2;dx*=f;dy*=f;
        n1.vx-=dx;n1.vy-=dy;n2.vx+=dx;n2.vy+=dy;}}
    for(i=0;i<edges.length;i++){e=edges[i];if(e.hidden)continue;
      dx=e.b.x-e.a.x;dy=e.b.y-e.a.y;d=Math.sqrt(dx*dx+dy*dy)+0.01;
      f=(d-110)*0.014;dx/=d;dy/=d;
      e.a.vx+=dx*f;e.a.vy+=dy*f;e.b.vx-=dx*f;e.b.vy-=dy*f;}
    nodes.forEach(function(n){
      if(n.hidden)return;
      if(n.type==='api'){
        n.vx+=(n.cx-n.x)*0.0022;n.vy+=(n.cy-n.y)*0.0022;
      }else{
        n.vx+=-n.x*0.0042;n.vy+=-n.y*0.0042;
      }
      n.vx*=0.82;n.vy*=0.82;
      if(n!==drag){n.x+=n.vx;n.y+=n.vy;}
    });
    alpha*=0.985;
  }

  function isMatch(n){
    return !!searchTerm&&n.label.toLowerCase().indexOf(searchTerm)!==-1;
  }

  function nodeDim(n){
    if(searchSet&&!searchSet.has(n))return true;
    if(hoverN&&neigh&&!neigh.has(n))return true;
    if(legendHover&&n.type==='api'&&n.cat!==legendHover)return true;
    if(legendHover&&n.type==='fn'){
      var touches=false;
      for(var i=0;i<adj[n.i].length;i++){
        var o=(adj[n.i][i].a===n)?adj[n.i][i].b:adj[n.i][i].a;
        if(o.cat===legendHover){touches=true;break;}
      }
      if(!touches)return true;
    }
    return false;
  }

  function drawLabels(c2,w2,force){
    if(!labelsOn&&!force)return;
    var placed=[];
    var order=nodes.filter(function(n){return !n.hidden&&n.type==='api';})
      .sort(function(a,b){return b.w-a.w;});
    c2.font='10px Consolas, monospace';
    c2.textAlign='left';c2.textBaseline='middle';
    for(var i=0;i<order.length;i++){
      var n=order[i];
      var sx=n.x*k+ox,sy=n.y*k+oy;
      var wt=c2.measureText(n.label).width;
      var rect={x:sx+n.r+5,y:sy-7,w:wt+2,h:14};
      if(rect.x>w2-4||rect.y<-10||rect.y>H+10)continue;
      var hit=false;
      for(var j=0;j<placed.length;j++){
        var p=placed[j];
        if(!(rect.x>p.x+p.w||rect.x+rect.w<p.x||
             rect.y>p.y+p.h||rect.y+rect.h<p.y)){hit=true;break;}
      }
      if(hit)continue;
      placed.push(rect);
      c2.globalAlpha=nodeDim(n)?0.18:0.9;
      c2.fillStyle='#b8c0ca';
      c2.fillText(n.label,rect.x,sy);
    }
    if((labelsOn||force)&&k>1.5){
      c2.font='9px Consolas, monospace';
      c2.textAlign='center';c2.textBaseline='top';
      for(var f2=0;f2<nodes.length;f2++){
        var fn2=nodes[f2];
        if(fn2.hidden||fn2.type!=='fn')continue;
        c2.globalAlpha=nodeDim(fn2)?0.15:0.8;
        c2.fillStyle='#7d8894';
        c2.fillText(fn2.label,fn2.x*k+ox,fn2.y*k+oy+10);
      }
      c2.textAlign='left';c2.globalAlpha=1;
    }
    if(searchTerm&&matches.length){
      c2.font='bold 10px Consolas, monospace';
      c2.fillStyle='#f0b429';
      for(var m2=0;m2<nodes.length;m2++){
        var mn=nodes[m2];
        if(mn.hidden||!isMatch(mn))continue;
        c2.globalAlpha=1;
        c2.fillText(mn.label,mn.x*k+ox+mn.r+5,mn.y*k+oy);
      }
    }
    c2.globalAlpha=1;
  }

  function draw(c2,w2,h2,forceLabels){
    if(c2===undefined){c2=ctx;w2=W;h2=H;}
    c2.clearRect(0,0,w2,h2);
    c2.save();c2.strokeStyle='rgba(120,145,175,.055)';c2.lineWidth=1;
    var grid=32;for(var gx=(ox%grid+grid)%grid;gx<w2;gx+=grid){c2.beginPath();c2.moveTo(gx,0);c2.lineTo(gx,h2);c2.stroke();}
    for(var gy=(oy%grid+grid)%grid;gy<h2;gy+=grid){c2.beginPath();c2.moveTo(0,gy);c2.lineTo(w2,gy);c2.stroke();}
    c2.restore();
    var i,e,sx,sy,ex,ey,dim;
    var now=Date.now();
    for(i=0;i<edges.length;i++){
      e=edges[i];if(e.hidden||e.a.hidden||e.b.hidden)continue;
      dim=nodeDim(e.a)||nodeDim(e.b);
      var hl=hoverN&&(e.a===hoverN||e.b===hoverN);
      var sm=searchSet&&(isMatch(e.a)||isMatch(e.b));
      sx=e.a.x*k+ox;sy=e.a.y*k+oy;ex=e.b.x*k+ox;ey=e.b.y*k+oy;
      var ddx=ex-sx,ddy=ey-sy,dd=Math.sqrt(ddx*ddx+ddy*ddy)+0.01;
      var cxp=(sx+ex)/2+(-ddy/dd)*e.curv*dd,
          cyp=(sy+ey)/2+( ddx/dd)*e.curv*dd;
      var as=4.2+Math.min(e.w,6)*0.5;
      var tr=Math.max(e.b.r*k*0.85,2.2)+as+1.5;
      var t2x=ex-cxp,t2y=ey-cyp,t2l=Math.sqrt(t2x*t2x+t2y*t2y)+0.01;
      t2x/=t2l;t2y/=t2l;
      var px=ex-t2x*tr,py=ey-t2y*tr;
      var col=hl?'#8fb7e8':(e.b.color||'#5f7492');
      c2.globalAlpha=dim?0.05:(hl?0.95:(sm?0.62:0.13));
      c2.strokeStyle=col;c2.fillStyle=col;
      c2.lineWidth=hl?1.8:(0.6+Math.min(e.w,6)*0.26);
      c2.beginPath();c2.moveTo(sx,sy);
      c2.quadraticCurveTo(cxp,cyp,px,py);c2.stroke();
      c2.beginPath();
      c2.moveTo(px+t2x*as,py+t2y*as);
      c2.lineTo(px-t2x*as*0.6-t2y*as*0.5,py-t2y*as*0.6+t2x*as*0.5);
      c2.lineTo(px-t2x*as*0.6+t2y*as*0.5,py-t2y*as*0.6-t2x*as*0.5);
      c2.closePath();c2.fill();
    }
    c2.globalAlpha=1;
    for(i=0;i<nodes.length;i++){
      var n=nodes[i];if(n.hidden)continue;
      sx=n.x*k+ox;sy=n.y*k+oy;
      dim=nodeDim(n);
      c2.globalAlpha=dim?0.12:1;
      if(n.type==='api'){
        c2.shadowColor=n.color;c2.shadowBlur=dim?0:8;
        c2.beginPath();
        c2.fillStyle=n.color;
        c2.arc(sx,sy,Math.max(n.r*k*0.85,2.2),0,6.2832);
        c2.fill();
        c2.shadowBlur=0;
        if(isMatch(n)){
          var ph=(now/400)%6.2832,
              rr=Math.max(n.r*k*0.85,2.2)+5+Math.sin(ph)*1.6;
          c2.globalAlpha=dim?0.2:0.85;
          c2.lineWidth=1.4;c2.strokeStyle='#f0b429';
          c2.beginPath();c2.arc(sx,sy,rr,0,6.2832);c2.stroke();
        }
        if(n===hoverN){c2.lineWidth=2;c2.strokeStyle='#e5e7eb';
          c2.beginPath();c2.arc(sx,sy,Math.max(n.r*k*0.85,2.2)+3,0,6.2832);
          c2.stroke();}
      }else{
        var s2=6.5;
        c2.fillStyle='#525c68';
        c2.beginPath();
        if(c2.roundRect){c2.roundRect(sx-s2,sy-s2,s2*2,s2*2,2);}
        else{c2.rect(sx-s2,sy-s2,s2*2,s2*2);}
        c2.fill();
        if(n===hoverN){c2.lineWidth=2;c2.strokeStyle='#e5e7eb';c2.stroke();}
      }
    }
    c2.globalAlpha=1;
    drawLabels(c2,w2,forceLabels);
  }

  function fit(){
    var vis=nodes.filter(function(n){return !n.hidden;});
    if(!vis.length){k=1;ox=0;oy=0;return;}
    var minX=1e9,maxX=-1e9,minY=1e9,maxY=-1e9;
    vis.forEach(function(n){minX=Math.min(minX,n.x);maxX=Math.max(maxX,n.x);
      minY=Math.min(minY,n.y);maxY=Math.max(maxY,n.y);});
    var w=Math.max(maxX-minX,60),h=Math.max(maxY-minY,60);
    k=Math.min((W-150)/w,(H-110)/h,1.8);
    ox=W/2-((minX+maxX)/2)*k;oy=H/2-((minY+maxY)/2)*k;
  }
  function runLayoutSync(){
    seedLayout();
    alpha=0;
    fit();
  }

  canvas.addEventListener('mousedown',function(ev){
    var p=toWorld(ev.clientX,ev.clientY);
    var near=pick(p);
    if(near){drag=near;}
    else{panning=true;mx=ev.clientX;my=ev.clientY;
      canvas.classList.add('dragging');}
    ev.preventDefault();
  });
  window.addEventListener('mousemove',function(ev){
    if(drag){var p=toWorld(ev.clientX,ev.clientY);
      drag.x=p.x;drag.y=p.y;drag.vx=0;drag.vy=0;
      draw();}
    else if(panning){ox+=ev.clientX-mx;oy+=ev.clientY-my;
      mx=ev.clientX;my=ev.clientY;draw();}
  });
  window.addEventListener('mouseup',function(){
    drag=null;panning=false;canvas.classList.remove('dragging');draw();});
  canvas.addEventListener('mousemove',function(ev){
    var p=toWorld(ev.clientX,ev.clientY);
    var n=pick(p);
    if(n!==hoverN){
      hoverN=n;neigh=computeNeighborhood(n);
      if(n){
        var r=canvas.getBoundingClientRect();
        var meta;
        if(n.type==='api'){
          meta=(n.cat?n.cat:'API')+' &middot; '+n.w+
            ' caller function(s)';
        }else{
          meta='caller function &middot; '+n.w+' API call(s)';
        }
        tip.innerHTML='<b>'+escHtml(n.label)+'</b><br>'+
          '<span style="color:#9ca3af">'+meta+'</span>';
        tip.style.display='block';
        tip.style.left=Math.min(ev.clientX-r.left+14,W-200)+'px';
        tip.style.top=(ev.clientY-r.top+14)+'px';
      }else{tip.style.display='none';}
      draw();
    }
  });
  canvas.addEventListener('mouseleave',function(){
    hoverN=null;neigh=null;tip.style.display='none';draw();});
  canvas.addEventListener('wheel',function(ev){
    ev.preventDefault();
    var r=canvas.getBoundingClientRect();
    var cx=ev.clientX-r.left,cy=ev.clientY-r.top;
    var factor=ev.deltaY<0?1.12:0.89;
    var nk=Math.max(0.25,Math.min(4,k*factor));
    ox=cx-(cx-ox)*(nk/k);oy=cy-(cy-oy)*(nk/k);
    k=nk;draw();
  },{passive:false});
  canvas.addEventListener('dblclick',function(){fit();draw();});
  document.getElementById('btn-fit').addEventListener('click',function(){fit();draw();});
  document.getElementById('btn-sim').addEventListener('click',function(){
    runLayoutSync();draw();});
  var bl=document.getElementById('btn-labels');
  bl.addEventListener('click',function(){
    labelsOn=!labelsOn;
    bl.classList.toggle('active',labelsOn);
    draw();
  });
  document.getElementById('btn-png').addEventListener('click',function(){
    try{
      var dpr=window.devicePixelRatio||1;
      var oc=document.createElement('canvas');
      oc.width=canvas.width;oc.height=canvas.height;
      var octx=oc.getContext('2d');
      octx.setTransform(dpr,0,0,dpr,0,0);
      octx.fillStyle='#050505';octx.fillRect(0,0,W,H);
      var savedH=hoverN,savedL=legendHover;
      hoverN=null;neigh=null;legendHover=null;
      draw(octx,W,H,true);
      hoverN=savedH;legendHover=savedL;
      var a=document.createElement('a');
      a.download='winapi_graph.png';
      a.href=oc.toDataURL('image/png');
      a.click();
    }catch(e){}
  });
  function pick(p){
    var best=null,bd=14/k;
    for(var i=0;i<nodes.length;i++){var n=nodes[i];if(n.hidden)continue;
      var dx=n.x-p.x,dy=n.y-p.y;var d=Math.sqrt(dx*dx+dy*dy);
      if(d<bd+n.r/k){best=n;bd=d;}}
    return best;
  }
  function centerOn(n){
    if(k<1.05)k=1.25;
    ox=W/2-n.x*k;oy=H/2-n.y*k;
  }
  function applySearch(){
    searchTerm=gs.value.trim().toLowerCase();
    matches=[];mi=0;searchSet=null;
    if(searchTerm){
      nodes.forEach(function(n){if(!n.hidden&&isMatch(n))matches.push(n);});
      if(matches.length){
        searchSet=new Set();
        matches.forEach(function(m){
          computeNeighborhood(m).forEach(function(x){searchSet.add(x);});
        });
        centerOn(matches[0]);
      }
    }
    draw();
  }
  var gs=document.getElementById('gsearch');
  if(gs){
    gs.addEventListener('input',applySearch);
    gs.addEventListener('keydown',function(ev){
      if(ev.key==='Enter'&&matches.length){
        mi=(mi+1)%matches.length;
        centerOn(matches[mi]);draw();
        ev.preventDefault();
      }
    });
  }
  function escHtml(s){return String(s).replace(/&/g,'&amp;')
    .replace(/</g,'&lt;').replace(/>/g,'&gt;');}
  resize();
  seedLayout();
  runLayoutSync();
  draw();
}
}catch(err){
  var w2=document.getElementById('gwrap');
  if(w2){var d2=document.createElement('div');d2.className='gempty';
  d2.textContent='Graph rendering error: '+err;w2.appendChild(d2);}
}
})();
</script>
</body>
</html>
"""


def _risk_badge_style(level):
    return "risk-%s" % level


def build_html(res):
    meta = res["meta"]
    st = res["stats"]
    risk = res["risk"]

    subtitle = []
    if meta.get("file"):
        subtitle.append(esc(meta["file"]))
    if meta.get("arch"):
        subtitle.append(esc(meta["arch"]))
    if meta.get("ida_version"):
        subtitle.append(esc(meta["ida_version"]))
    subtitle.append(esc(meta.get("generated", "")))
    sub = " &nbsp;&middot;&nbsp; ".join(subtitle)
    if meta.get("md5"):
        sub += "<br>MD5: <span style='color:#8a93a0'>%s</span>" % esc(
            meta["md5"][:32])
    if meta.get("dynamic_apis"):
        sub += "<br><span style='color:#63c9d3'>+%d dynamically resolved " \
               "API(s) detected</span>" % meta["dynamic_apis"]

    stats_html = "".join(
        '<div class="stat"><div class="n">%s</div><div class="l">%s</div></div>'
        % (v, l) for v, l in [
            (st["functions"], "Analyzed Functions"),
            (st["imports"], "Imported APIs"),
            (st["patterns"], "Behavior Patterns"),
            (st["categories"], "API Categories"),
        ])

                   
    cats = res["categories"]
    if cats:
        mx = max(c["count"] for c in cats) or 1
        cat_html = []
        for c in cats:
            w = int(round(c["count"] * 100.0 / mx))
            color = CAT_COLORS.get(c["name"], "#8a8a8a")
            cat_html.append(
                '<div class="cat"><div class="row">'
                '<span class="cnt">APIs %d</span>'
                '<span class="nm">%s</span></div>'
                '<div class="track"><div class="fill" style="width:%d%%;'
                'background:linear-gradient(90deg,%s33,%s)"></div></div></div>'
                % (c["count"], esc(c["name"]), w, color, color))
        cats_html = "".join(cat_html)
    else:
        cats_html = '<div class="empty">No known Windows APIs were detected ' \
                    'in the import table. The binary may be packed or use ' \
                    'only dynamic resolution.</div>'

                     
    if res["subsystems"]:
        subs_html = '<div class="chips">' + "".join(
            '<span class="chip-s">%s <b>(%d)</b></span>' % (esc(s["name"]),
                                                            s["count"])
            for s in res["subsystems"]) + '</div>'
    else:
        subs_html = '<div class="empty">No subsystem information.</div>'

              
    if res["patterns"]:
        pat_html = []
        for p in res["patterns"]:
            fns = p["functions"]
            shown = fns[:8]
            fn_html = "".join(
                '<div class="f">&bull; %s <span style="color:#5b6470">@ %s</span>'
                ' <span style="color:#64748b">[%s]</span></div>'
                % (esc(f["name"]), esc(f["ea"]),
                   esc(", ".join(f["apis"][:6]) +
                       (" ..." if len(f["apis"]) > 6 else "")))
                for f in shown)
            if len(fns) > 8:
                fn_html += '<div class="f" style="color:#5b6470">+ %d more ' \
                           'function(s)...</div>' % (len(fns) - 8)
            attck = p.get("attck") or ""
            attck_chip = ('<span class="achip">ATT&amp;CK %s</span>' % esc(attck)
                          if attck else "")
            pat_html.append(
                '<div class="pat" style="--sev:%s">'
                '<div class="top"><h3>%s</h3>'
                '<span class="chips-r">%s<span class="schip %s">%s</span></span></div>'
                '<div class="desc">%s</div>'
                '<div class="chain">%s</div>'
                '<div class="fns">%s</div></div>'
                % (CAT_COLORS.get(p["severity"], "#64748b"),
                   esc(p["name"]), attck_chip, p["severity"],
                   SEV_LABEL[p["severity"]],
                   esc(p["desc"]), esc(p["chain"]), fn_html))
        pats_html = "".join(pat_html)
    else:
        pats_html = '<div class="empty">No suspicious behavior patterns ' \
                    'detected.</div>'

                                  
    techs = {}
    for p in res["patterns"]:
        t = p.get("attck") or ""
        if t:
            techs.setdefault(t, set()).add(p["name"])
    if techs:
        mchips = "".join(
            '<span class="ioc" style="border-color:#4c3a6e">'
            '<span class="t" style="color:#b39ddb">%s</span>%s'
            '<span style="color:#6b7280;font-size:10.5px">(%s)</span></span>'
            % (esc(tid), esc(MITRE_NAMES.get(tid, "Technique")),
               esc(", ".join(sorted(nms)) if len(sorted(nms)) <= 2
                   else "%s + %d more" % (sorted(nms)[0], len(nms) - 1)))
            for tid, nms in sorted(techs.items()))
        mitre_section = (
            '<section><h2>MITRE ATT&amp;CK Mapping</h2>'
            '<div class="chips">%s</div>'
            '<div class="note">Detected behavior chains mapped to MITRE '
            'ATT&amp;CK techniques - use these IDs in threat reports, '
            'detection rules and threat-intel sharing.</div></section>'
            % mchips)
    else:
        mitre_section = ""

                 
    ioc_section = ""
    if res["iocs"]:
        chips = "".join(
            '<span class="ioc"><span class="t">%s</span>%s<span '
            'style="color:#6b7280;font-size:10.5px">(%s)</span></span>'
            % (esc(i["type"]), esc(i["value"]), esc(i["tag"]))
            for i in res["iocs"][:60])
        ioc_values = esc("\n".join(i["value"] for i in res["iocs"]))
        ioc_section = ('<section><h2>Extracted IOCs</h2>'
                       '<div style="margin:-4px 0 10px;display:flex;'
                       'gap:10px;align-items:center">'
                       '<button class="gbtn" id="btn-copy-ioc">'
                       'Copy all IOCs</button>'
                       '<span id="copy-done" style="display:none;'
                       'color:#34d399;font-size:11.5px">Copied to '
                       'clipboard</span></div>'
                       '<div class="chips">%s</div>'
                       '<div id="ioc-list" style="display:none">%s</div>'
                       '<div class="note">Extraction source: static '
                       'strings of the binary. Verify before acting on '
                       'them.</div></section>'
                       % (chips, ioc_values))

                                
    str_section = ""
    if res["string_findings"]:
        rows = "".join(
            '<tr><td>%s</td><td><span class="rchip %s">%s</span></td>'
            '<td>%s</td><td>%s</td></tr>'
            % (esc(f["tag"]), f["severity"], f["severity"].upper(),
               esc(f["value"]), esc(f["function"] or "-"))
            for f in res["string_findings"][:40])
        str_section = ('<section><h2>Suspicious Strings</h2>'
                       '<div class="tblwrap"><table>'
                       '<thead><tr><th>Tag</th><th>Severity</th>'
                       '<th>String</th><th>Function</th></tr></thead>'
                       '<tbody>%s</tbody></table></div></section>' % rows)

               
    rows = []
    entries = []
    for im in sorted(res["imports"],
                     key=lambda x: (CATEGORY_ORDER.index(x["category"])
                                    if x["category"] in CATEGORY_ORDER else 99,
                                    -x["callers"], x["name"])):
        entries.append(im)
    for d in res["dynamic_apis"]:
        entries.append({
            "category": d["category"],
            "name": d["name"],
            "subsystem": "Dynamically Resolved",
            "risk": d["risk"],
            "call_sites": "-",
            "callers": d["function"],
        })
    total_rows = len(entries)
    shown_rows = entries[:MAX_TABLE_ROWS]
    for e in shown_rows:
        callers = e.get("callers", 0)
        callers_s = str(callers)
        cs = e.get("call_sites", "-")
        cs_s = str(cs) if cs != 0 else "-"
        rows.append(
            '<tr><td>%s</td><td class="r">%s</td><td>%s</td>'
            '<td><span class="rchip %s">%s</span></td><td class="r">%s</td></tr>'
            % (esc(e["category"]), esc(e["name"]), esc(e["subsystem"]),
               e["risk"], e["risk"].upper(), esc(cs_s)))
    if rows:
        table_html = "".join(rows)
    else:
        table_html = ('<tr><td colspan="5" style="text-align:center;'
                      'color:#6b7280">No APIs detected</td></tr>')

    note = ""
    if total_rows > len(shown_rows):
        note = ('<div class="note">Showing %d of %d APIs - the full list is '
                'available in the JSON / CSV exports.</div>'
                % (len(shown_rows), total_rows))
    if res.get("truncated"):
        note += ('<div class="note">Note: large binary - detailed function '
                 'list was capped to %d entries.</div>' % MAX_FUNC_LIST)

    footer = ('Generated by <b>WinAPI Behavior Mapper</b> v%s (IDAPython) '
              '&nbsp;&middot;&nbsp; %s function(s) analyzed in %s s'
              '<br><span style="color:#8a93a0">Crafted by <b>%s</b>'
              ' &nbsp;&middot;&nbsp; GitHub: <a href="%s" target="_blank" '
              'rel="noopener" style="color:#63c9d3;text-decoration:none">'
              '%s</a>'
              ' &nbsp;&middot;&nbsp; Telegram: <a href="%s" target="_blank" '
              'rel="noopener" style="color:#63c9d3;text-decoration:none">'
              '%s</a></span>'
              '<br><span style="color:#4b5563">for defensive research '
              'only</span>'
              % (esc(__version__), st["functions"], meta.get("seconds", 0),
                 esc(AUTHOR_NAME), AUTHOR_GITHUB, esc(AUTHOR_GITHUB),
                 AUTHOR_TELEGRAM_URL, esc(AUTHOR_TELEGRAM)))

    graph_json = json.dumps(res["graph"], ensure_ascii=False,
                            default=str).replace("</", "<\\/")

    html = (HTML_TEMPLATE
            .replace("__RISKLEVEL__", esc(risk.get("level", "Low")))
            .replace("__RISKSCORE__", str(risk.get("score", 0)))
            .replace("__SUBTITLE__", sub)
            .replace("__STATS__", stats_html)
            .replace("__CATS__", cats_html)
            .replace("__SUBSYS__", subs_html)
            .replace("__PATTERNS__", pats_html)
            .replace("__MITRESECTION__", mitre_section)
            .replace("__IOCSECTION__", ioc_section)
            .replace("__STRSECTION__", str_section)
            .replace("__TABLE__", table_html)
            .replace("__NOTE__", note)
            .replace("__FOOTER__", footer)
            .replace("__GRAPH_JSON__", graph_json))
    return html


                                                                             
                                        
                                                                             
def _demo_result():
    """Synthetic result mirroring the dashboard design (no IDA needed)."""
    res = new_result()
    res["meta"].update({
        "file": "malware_sample.exe", "arch": "x86 (32-bit)",
        "ida_version": "IDA 9.4 (demo data)",
        "md5": "d41d8cd98f00b204e9800998ecf8427e",
        "generated": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    })

    demo_dll = {
        "OpenProcess": "KERNEL32.dll", "TerminateProcess": "KERNEL32.dll",
        "WriteProcessMemory": "KERNEL32.dll", "WinExec": "KERNEL32.dll",
        "CreateThread": "KERNEL32.dll", "CreateRemoteThread": "KERNEL32.dll",
        "QueueUserAPC": "KERNEL32.dll", "SuspendThread": "KERNEL32.dll",
        "ResumeThread": "KERNEL32.dll", "TerminateThread": "KERNEL32.dll",
        "SetThreadContext": "KERNEL32.dll", "ExitThread": "KERNEL32.dll",
        "GetCurrentThreadId": "KERNEL32.dll",
        "VirtualAlloc": "KERNEL32.dll", "VirtualAllocEx": "KERNEL32.dll",
        "VirtualFree": "KERNEL32.dll", "RtlMoveMemory": "ntdll.dll",
        "CreateFileMappingW": "KERNEL32.dll", "MapViewOfFile": "KERNEL32.dll",
        "UnmapViewOfFile": "KERNEL32.dll", "HeapAlloc": "KERNEL32.dll",
        "HeapFree": "KERNEL32.dll", "GlobalAlloc": "KERNEL32.dll",
        "Sleep": "KERNEL32.dll",
        "RegOpenKeyExW": "ADVAPI32.dll", "RegCreateKeyExW": "ADVAPI32.dll",
        "RegSetValueExW": "ADVAPI32.dll", "RegQueryValueExW": "ADVAPI32.dll",
        "RegCloseKey": "ADVAPI32.dll", "RegDeleteKeyW": "ADVAPI32.dll",
        "WSAStartup": "WS2_32.dll", "socket": "WS2_32.dll",
        "connect": "WS2_32.dll", "send": "WS2_32.dll",
        "InternetOpenW": "WININET.dll", "InternetOpenUrlW": "WININET.dll",
        "LoadLibraryW": "KERNEL32.dll", "GetProcAddress": "KERNEL32.dll",
        "GetModuleHandleW": "KERNEL32.dll",
        "IsDebuggerPresent": "KERNEL32.dll",
        "CheckRemoteDebuggerPresent": "KERNEL32.dll",
        "NtQueryInformationProcess": "ntdll.dll",
    }

    funcs = [
        ("DllMain", 0x401000, ["VirtualAlloc", "RtlMoveMemory"], []),
        ("main", 0x401070, [], []),
        ("resolve_apis", 0x4010B0,
         ["LoadLibraryW", "GetProcAddress", "GetModuleHandleW"],
         ["VirtualAllocEx", "kernel32.dll", "ws2_32.dll", "wininet.dll"]),
        ("anti_debug_check", 0x401210,
         ["IsDebuggerPresent", "CheckRemoteDebuggerPresent",
          "NtQueryInformationProcess"], []),
        ("inject_payload", 0x4012E0,
         ["OpenProcess", "VirtualAllocEx", "WriteProcessMemory",
          "CreateRemoteThread"], []),
        ("apc_inject", 0x4013D0,
         ["OpenProcess", "VirtualAllocEx", "WriteProcessMemory",
          "QueueUserAPC"], []),
        ("persist_run_key", 0x4014B0,
         ["RegOpenKeyExW", "RegCreateKeyExW", "RegSetValueExW"],
         ["Software\\Microsoft\\Windows\\CurrentVersion\\Run", "Explorer"]),
        ("beacon_loop", 0x4015C0,
         ["WSAStartup", "socket", "connect", "send", "Sleep"],
         ["http://192.0.2.123:8080/gate.php", "User-Agent: Mozilla/5.0"]),
        ("download_exec", 0x4016D0,
         ["InternetOpenW", "InternetOpenUrlW", "VirtualAlloc", "RtlMoveMemory",
          "CreateThread"],
         ["http://update-service.xyz/payload.bin"]),
        ("stage_payload", 0x4017E0, ["VirtualAlloc", "RtlMoveMemory"], []),
        ("map_config", 0x401840,
         ["CreateFileMappingW", "MapViewOfFile", "UnmapViewOfFile"], []),
        ("heap_mgr", 0x4018D0, ["HeapAlloc", "HeapFree", "GlobalAlloc"], []),
        ("thread_worker", 0x401940,
         ["CreateThread", "GetCurrentThreadId", "ExitThread"], []),
        ("thread_pool", 0x4019B0,
         ["CreateThread", "SuspendThread", "ResumeThread", "SetThreadContext",
          "TerminateThread"], []),
        ("reg_config", 0x401A20, ["RegQueryValueExW", "RegCloseKey"], []),
        ("reg_cleanup", 0x401A80, ["RegDeleteKeyW"], []),
        ("cleanup", 0x401AD0, ["VirtualFree", "TerminateProcess"], []),
        ("watchdog", 0x401B30,
         ["SuspendThread", "ResumeThread", "WinExec"], []),
    ]

    used = {}
    for _nm, _ea, apis, _strs in funcs:
        for a in apis:
            used[a] = used.get(a, 0) + 1

    for a in sorted(used):
        cat, sub, risk, proper = classify_api(a, demo_dll.get(a, ""))
        res["imports"].append({
            "name": proper or a, "dll": demo_dll.get(a, "-"),
            "category": cat, "subsystem": sub, "risk": risk,
            "call_sites": used[a] * 2, "callers": used[a],
        })

    res["dynamic_apis"].append({
        "name": "VirtualAllocEx", "category": CAT_MEMORY, "risk": "high",
        "function": "resolve_apis", "ea": "0x004010B0",
    })

    res["functions"] = [
        {"ea": "0x%08X" % ea, "name": nm,
         "apis": sorted(apis) if apis else [],
         "call_sites": sum(2 for _ in apis) if apis else 0,
         "strings": strs}
        for nm, ea, apis, strs in funcs
    ]

    fn_records = []
    all_strings = []
    for nm, ea, apis, strs in funcs:
        rec = {"ea": ea, "name": nm,
               "apis": {a.lower(): 2 for a in apis},
               "strings": list(strs)}
        if nm == "resolve_apis":
            rec["apis"]["virtualallocex"] = 1
        fn_records.append(rec)
        for s in strs:
            all_strings.append((s, nm))

    res["patterns"] = match_patterns(fn_records)
    cat_count = {}
    sub_count = {}
    for im in res["imports"]:
        cat_count[im["category"]] = cat_count.get(im["category"], 0) + 1
        sub_count[im["subsystem"]] = sub_count.get(im["subsystem"], 0) + 1
    cat_count[CAT_MEMORY] = cat_count.get(CAT_MEMORY, 0) + 1
    res["categories"] = sorted([{"name": c, "count": n}
                                for c, n in cat_count.items()],
                               key=lambda x: -x["count"])
    res["subsystems"] = sorted([{"name": s, "count": n}
                                for s, n in sub_count.items()],
                               key=lambda x: -x["count"])
    res["iocs"] = extract_iocs([v for v, _f in all_strings])
    res["string_findings"] = scan_string_findings(all_strings)
    res["stats"] = {
        "functions": len(funcs),
        "imports": len(res["imports"]),
        "patterns": len(res["patterns"]),
        "categories": len(res["categories"]),
    }
    res["meta"]["dynamic_apis"] = 1
    res["meta"]["seconds"] = 0.42
    res["risk"] = compute_risk(res["patterns"], res["iocs"], 1)

    dyn_map = {"virtualallocex": "VirtualAllocEx"}
    res["graph"] = build_graph(fn_records, dyn_map)
    return res


                                                                             
                                           
                                                                             
if IN_IDA:
    class WinApiMapperPlugin(idaapi.plugin_t):
        flags = 0
        comment = ("Classify WinAPI usage, detect suspicious behavior "
                   "chains, extract IOCs, compute risk score | by %s (%s)"
                   % (AUTHOR_NAME, AUTHOR_TELEGRAM))
        help = "Analyzes imports and call sites, exports HTML/JSON/CSV/MD/DOT"
        wanted_name = "WinAPI Behavior Mapper"
        wanted_hotkey = "Ctrl-Shift-W"

        def init(self):
            return idaapi.PLUGIN_OK

        def run(self, arg):
            try:
                if isinstance(arg, str) and arg.startswith("dir="):
                    run_ida_analysis(output_dir=arg[4:])
                else:
                    run_ida_analysis()
            except Exception as e:
                _wait_hide()
                _log("[!] %s failed: %s", __tool__, e)
                try:
                    import traceback
                    _log(traceback.format_exc())
                except Exception:
                    pass

        def term(self):
            pass

    def PLUGIN_ENTRY():
        return WinApiMapperPlugin()


def _cli():
    print("%s v%s | Author: %s | GitHub: %s | Telegram: %s"
          % (__tool__, __version__, AUTHOR_NAME, AUTHOR_GITHUB,
             AUTHOR_TELEGRAM))
    args = sys.argv[1:]
    if "--demo" in args:
        i = args.index("--demo")
        out = args[i + 1] if len(args) > i + 1 and not args[i + 1].startswith(
            "-") else "sample_report.html"
        res = _demo_result()
        outdir = os.path.dirname(os.path.abspath(out)) or "."
        with open(out, "w", encoding="utf-8") as f:
            f.write(build_html(res))
        print("[+] Demo dashboard written to: %s" % os.path.abspath(out))
        print("    Open it in any browser to preview the report style.")
        try:
            write_dot(res, os.path.join(outdir, "WinAPI_Call_Graph.dot"))
            write_csv(res,
                      os.path.join(outdir, "WinAPI_Behavior_Report.csv"))
            with open(os.path.join(outdir, "WinAPI_Behavior_Report.json"),
                      "w", encoding="utf-8") as f:
                json.dump(res, f, ensure_ascii=False, indent=2, default=str)
            with open(os.path.join(outdir,
                                   "WinAPI_Behavior_Report_Summary.md"),
                      "w", encoding="utf-8") as f:
                f.write(build_md(res))
            print("[+] Sample exports also written: "
                  ".html / .dot / .csv / .json / .md")
        except Exception as e:
            print("[!] Extra sample exports failed: %s" % e)
        return
    print(__doc__)


if IN_IDA:
    if __name__ == "__main__":
        try:
            run_ida_analysis()
        finally:
            _wait_hide()
else:
    if __name__ == "__main__":
        _cli()
