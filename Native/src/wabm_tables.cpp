#include "wabm_tables.h"
#include <unordered_map>
#include <map>
#include <mutex>

namespace wabm {

static const struct { const char *n, *cat, *sub, *risk; } g_tbl[] =
{
          
{"CreateProcess","Process","Create process","CRITICAL"},
{"CreateProcessAsUser","Process","Create process","CRITICAL"},
{"CreateProcessWithLogon","Process","Create process","CRITICAL"},
{"CreateProcessWithToken","Process","Create process","CRITICAL"},
{"NtCreateProcess","Process","Native process create","CRITICAL"},
{"NtCreateProcessEx","Process","Native process create","CRITICAL"},
{"NtCreateUserProcess","Process","Native process create","CRITICAL"},
{"RtlCreateUserProcess","Process","Native process create","CRITICAL"},
{"WinExec","Process","Create process","HIGH"},
{"ShellExecute","Process","Shell execution","HIGH"},
{"ShellExecuteEx","Process","Shell execution","HIGH"},
{"OpenProcess","Process","Open other process","HIGH"},
{"NtOpenProcess","Process","Open other process","HIGH"},
{"ZwOpenProcess","Process","Open other process","HIGH"},
{"TerminateProcess","Process","Terminate process","HIGH"},
{"NtTerminateProcess","Process","Terminate process","HIGH"},
{"NtSuspendProcess","Process","Suspend process","HIGH"},
{"EnumProcesses","Process","Process enumeration","MEDIUM"},
{"CreateToolhelp32Snapshot","Process","Process enumeration","MEDIUM"},
{"Process32First","Process","Process enumeration","MEDIUM"},
{"Process32Next","Process","Process enumeration","MEDIUM"},
{"GetCurrentProcess","Process","Self process handle","LOW"},
{"GetCurrentProcessId","Process","Process identity","LOW"},
{"GetProcessId","Process","Process identity","LOW"},
{"GetExitCodeProcess","Process","Process state","LOW"},
{"GetCommandLine","Process","Command line access","LOW"},
{"GetStartupInfo","Process","Environment probe","LOW"},
{"LoadLibrary","Process","Module load","MEDIUM"},
{"LoadLibraryEx","Process","Module load","MEDIUM"},
{"LdrLoadDll","Process","Native module load","HIGH"},
{"GetModuleHandle","Process","Module lookup","LOW"},
{"GetModuleFileName","Process","Module path","LOW"},

         
{"CreateThread","Thread","Thread creation","MEDIUM"},
{"CreateRemoteThread","Thread","Remote thread","CRITICAL"},
{"CreateRemoteThreadEx","Thread","Remote thread","CRITICAL"},
{"NtCreateThreadEx","Thread","Native remote thread","CRITICAL"},
{"RtlCreateUserThread","Thread","Native remote thread","CRITICAL"},
{"NtCreateThread","Thread","Native thread create","HIGH"},
{"QueueUserAPC","Thread","APC queue","CRITICAL"},
{"QueueUserAPC2","Thread","APC queue","CRITICAL"},
{"NtQueueApcThread","Thread","Native APC queue","CRITICAL"},
{"NtQueueApcThreadEx","Thread","Native APC queue","CRITICAL"},
{"SuspendThread","Thread","Thread control","HIGH"},
{"NtSuspendThread","Thread","Native thread control","HIGH"},
{"ZwSuspendThread","Thread","Native thread control","HIGH"},
{"ResumeThread","Thread","Thread control","HIGH"},
{"NtResumeThread","Thread","Native thread control","HIGH"},
{"ZwResumeThread","Thread","Native thread control","HIGH"},
{"TerminateThread","Thread","Kill thread","HIGH"},
{"GetThreadContext","Thread","Thread context read","HIGH"},
{"NtGetContextThread","Thread","Thread context read","HIGH"},
{"SetThreadContext","Thread","Thread context write","CRITICAL"},
{"NtSetContextThread","Thread","Thread context write","CRITICAL"},
{"NtSetInformationThread","Thread","HideFromDebugger","HIGH"},
{"GetCurrentThread","Thread","Self thread handle","LOW"},
{"GetCurrentThreadId","Thread","Thread identity","LOW"},
{"SwitchToThread","Thread","Yield","LOW"},
{"Sleep","Thread","Sleep","LOW"},
{"SleepEx","Thread","Sleep","LOW"},
{"TlsAlloc","Thread","TLS slot","LOW"},
{"TlsGetValue","Thread","TLS slot","LOW"},
{"TlsSetValue","Thread","TLS slot","LOW"},
{"GetExitCodeThread","Thread","Thread state","LOW"},

         
{"VirtualAlloc","Memory","Memory alloc","MEDIUM"},
{"VirtualAllocEx","Memory","Remote memory alloc","HIGH"},
{"VirtualFree","Memory","Memory free","LOW"},
{"VirtualFreeEx","Memory","Memory free","LOW"},
{"VirtualProtect","Memory","Protection change","MEDIUM"},
{"VirtualProtectEx","Memory","Remote protection change","HIGH"},
{"NtProtectVirtualMemory","Memory","Native protection change","HIGH"},
{"VirtualQuery","Memory","Memory query","LOW"},
{"VirtualQueryEx","Memory","Remote memory query","MEDIUM"},
{"VirtualLock","Memory","Memory pin","LOW"},
{"VirtualUnlock","Memory","Memory pin","LOW"},
{"ReadProcessMemory","Memory","Cross-process read","HIGH"},
{"NtReadVirtualMemory","Memory","Native cross-process read","HIGH"},
{"ZwReadVirtualMemory","Memory","Native cross-process read","HIGH"},
{"WriteProcessMemory","Memory","Cross-process write","CRITICAL"},
{"NtWriteVirtualMemory","Memory","Native cross-process write","CRITICAL"},
{"ZwWriteVirtualMemory","Memory","Native cross-process write","CRITICAL"},
{"NtAllocateVirtualMemory","Memory","Native memory alloc","MEDIUM"},
{"ZwAllocateVirtualMemory","Memory","Native memory alloc","MEDIUM"},
{"NtMapViewOfSection","Memory","Section mapping","HIGH"},
{"ZwMapViewOfSection","Memory","Section mapping","HIGH"},
{"NtUnmapViewOfSection","Memory","Section unmap (hollowing)","HIGH"},
{"ZwUnmapViewOfSection","Memory","Section unmap (hollowing)","HIGH"},
{"CreateFileMapping","Memory","File mapping","MEDIUM"},
{"OpenFileMapping","Memory","Shared memory open","MEDIUM"},
{"MapViewOfFile","Memory","File mapping view","MEDIUM"},
{"MapViewOfFileEx","Memory","File mapping view","MEDIUM"},
{"UnmapViewOfFile","Memory","Mapping release","LOW"},
{"HeapCreate","Memory","Heap setup","LOW"},
{"HeapAlloc","Memory","Heap alloc","LOW"},
{"HeapReAlloc","Memory","Heap alloc","LOW"},
{"HeapFree","Memory","Heap free","LOW"},
{"GlobalAlloc","Memory","Legacy alloc","LOW"},
{"GlobalFree","Memory","Legacy free","LOW"},
{"LocalAlloc","Memory","Legacy alloc","LOW"},
{"LocalFree","Memory","Legacy free","LOW"},
{"RtlMoveMemory","Memory","Memory copy","MEDIUM"},
{"RtlZeroMemory","Memory","Memory clear","LOW"},
{"RtlDecompressBuffer","Memory","Decompression","LOW"},
{"FlushInstructionCache","Memory","Code cache flush","MEDIUM"},
{"GetWriteWatch","Memory","Dirty page tracking","LOW"},
{"GetProcAddress","Memory","Runtime resolution","MEDIUM"},
{"LdrGetProcedureAddress","Memory","Native runtime resolution","HIGH"},
{"LdrGetProcedureAddressEx","Memory","Native runtime resolution","HIGH"},

           
{"RegOpenKey","Registry","Registry read","LOW"},
{"RegOpenKeyEx","Registry","Registry read","MEDIUM"},
{"RegQueryValueEx","Registry","Registry read","MEDIUM"},
{"RegQueryValue","Registry","Registry read","LOW"},
{"RegCreateKey","Registry","Registry write","MEDIUM"},
{"RegCreateKeyEx","Registry","Registry write","HIGH"},
{"RegSetValueEx","Registry","Registry write","HIGH"},
{"RegSetValue","Registry","Registry write","MEDIUM"},
{"RegDeleteKey","Registry","Registry delete","MEDIUM"},
{"RegDeleteValue","Registry","Registry delete","MEDIUM"},
{"RegEnumKeyEx","Registry","Registry enumerate","LOW"},
{"RegEnumValue","Registry","Registry enumerate","LOW"},
{"RegConnectRegistry","Registry","Remote registry","HIGH"},
{"RegLoadKey","Registry","Hive load","MEDIUM"},
{"RegSaveKey","Registry","Hive save","MEDIUM"},
{"RegRestoreKey","Registry","Hive restore","MEDIUM"},
{"RegCloseKey","Registry","Registry close","LOW"},
{"RegNotifyChangeKeyValue","Registry","Registry watch","LOW"},
{"NtOpenKey","Registry","Native registry open","LOW"},
{"NtCreateKey","Registry","Native registry create","MEDIUM"},
{"NtSetValueKey","Registry","Native registry write","HIGH"},
{"NtQueryValueKey","Registry","Native registry read","MEDIUM"},
{"NtDeleteKey","Registry","Native registry delete","MEDIUM"},
{"NtEnumerateKey","Registry","Native registry enum","LOW"},

       
{"CreateFile","File","File access","MEDIUM"},
{"OpenFile","File","File access","LOW"},
{"ReadFile","File","File read","LOW"},
{"ReadFileEx","File","File read","LOW"},
{"WriteFile","File","File write","MEDIUM"},
{"WriteFileEx","File","File write","MEDIUM"},
{"DeleteFile","File","File delete","MEDIUM"},
{"CopyFile","File","File copy","MEDIUM"},
{"CopyFileEx","File","File copy","MEDIUM"},
{"MoveFile","File","File move","MEDIUM"},
{"MoveFileEx","File","File move/rename","MEDIUM"},
{"FindFirstFile","File","File enumeration","LOW"},
{"FindFirstFileEx","File","File enumeration","LOW"},
{"FindNextFile","File","File enumeration","LOW"},
{"FindClose","File","File enumeration","LOW"},
{"GetFileAttributes","File","File metadata","LOW"},
{"SetFileAttributes","File","File attribute change","MEDIUM"},
{"SetFileTime","File","Timestamp manipulation","MEDIUM"},
{"GetFileTime","File","File metadata","LOW"},
{"SetFilePointer","File","File seek","LOW"},
{"GetFileSize","File","File metadata","LOW"},
{"GetTempPath","File","Temp path","LOW"},
{"GetTempFileName","File","Temp file","LOW"},
{"CreateDirectory","File","Directory create","LOW"},
{"RemoveDirectory","File","Directory delete","MEDIUM"},
{"GetLogicalDrives","File","Drive enumeration","LOW"},
{"GetDriveType","File","Drive probe","LOW"},
{"NtCreateFile","File","Native file open","MEDIUM"},
{"NtOpenFile","File","Native file open","MEDIUM"},
{"NtReadFile","File","Native file read","LOW"},
{"NtWriteFile","File","Native file write","MEDIUM"},
{"NtDeleteFile","File","Native file delete","MEDIUM"},
{"NtQueryDirectoryFile","File","Native file enum","LOW"},

          
{"WSAStartup","Network","Winsock init","LOW"},
{"WSACleanup","Network","Winsock shutdown","LOW"},
{"socket","Network","Socket create","MEDIUM"},
{"WSASocket","Network","Socket create","MEDIUM"},
{"bind","Network","Socket bind","MEDIUM"},
{"listen","Network","Socket listen","MEDIUM"},
{"accept","Network","Socket accept","MEDIUM"},
{"connect","Network","Outbound connection","HIGH"},
{"WSAConnect","Network","Outbound connection","HIGH"},
{"send","Network","Data send","MEDIUM"},
{"recv","Network","Data receive","MEDIUM"},
{"sendto","Network","Data send","MEDIUM"},
{"recvfrom","Network","Data receive","MEDIUM"},
{"WSASend","Network","Data send","MEDIUM"},
{"WSARecv","Network","Data receive","MEDIUM"},
{"select","Network","Socket wait","LOW"},
{"closesocket","Network","Socket close","LOW"},
{"getaddrinfo","Network","DNS resolution","MEDIUM"},
{"GetAddrInfo","Network","DNS resolution","MEDIUM"},
{"gethostbyname","Network","DNS resolution","MEDIUM"},
{"getnameinfo","Network","Reverse DNS","LOW"},
{"inet_addr","Network","Address parse","LOW"},
{"htons","Network","Byte order","LOW"},
{"ntohs","Network","Byte order","LOW"},
{"setsockopt","Network","Socket options","LOW"},
{"ioctlsocket","Network","Socket control","LOW"},
{"InternetOpen","Network","WinINet session","MEDIUM"},
{"InternetConnect","Network","HTTP connection","MEDIUM"},
{"InternetOpenUrl","Network","URL fetch","HIGH"},
{"InternetReadFile","Network","HTTP read","MEDIUM"},
{"InternetCloseHandle","Network","Handle close","LOW"},
{"InternetSetOption","Network","HTTP options","LOW"},
{"InternetCrackUrl","Network","URL parse","LOW"},
{"HttpOpenRequest","Network","HTTP request","MEDIUM"},
{"HttpSendRequest","Network","HTTP request send","HIGH"},
{"HttpQueryInfo","Network","HTTP metadata","LOW"},
{"WinHttpOpen","Network","WinHTTP session","MEDIUM"},
{"WinHttpConnect","Network","HTTP connection","MEDIUM"},
{"WinHttpOpenRequest","Network","HTTP request","MEDIUM"},
{"WinHttpSendRequest","Network","HTTP request send","HIGH"},
{"WinHttpReceiveResponse","Network","HTTP response","MEDIUM"},
{"WinHttpReadData","Network","HTTP read","MEDIUM"},
{"WinHttpCloseHandle","Network","Handle close","LOW"},
{"WinHttpSetOption","Network","HTTP options","LOW"},
{"URLDownloadToFile","Network","File download","HIGH"},
{"URLDownloadToCacheFile","Network","File download","HIGH"},
{"DnsQuery_A","Network","DNS query","MEDIUM"},
{"DnsQuery_W","Network","DNS query","MEDIUM"},
{"DnsQueryEx","Network","DNS query","MEDIUM"},
{"GetAdaptersInfo","Network","Network recon","MEDIUM"},
{"GetNetworkParams","Network","Network recon","LOW"},

          
{"OpenSCManager","Service","SCM access","MEDIUM"},
{"CreateService","Service","Service install","HIGH"},
{"OpenService","Service","Service open","MEDIUM"},
{"StartService","Service","Service start","HIGH"},
{"ControlService","Service","Service control","MEDIUM"},
{"DeleteService","Service","Service delete","MEDIUM"},
{"EnumServicesStatus","Service","Service enumeration","MEDIUM"},
{"QueryServiceStatus","Service","Service query","LOW"},
{"ChangeServiceConfig","Service","Service reconfig","MEDIUM"},
{"StartServiceCtrlDispatcher","Service","Service entry","LOW"},
{"RegisterServiceCtrlHandler","Service","Service handler","LOW"},
{"NtLoadDriver","Service","Driver load","HIGH"},
{"ZwLoadDriver","Service","Driver load","HIGH"},
{"NtUnloadDriver","Service","Driver unload","MEDIUM"},

       
{"CreateMutex","Sync","Mutex","LOW"},
{"CreateMutexEx","Sync","Mutex","LOW"},
{"OpenMutex","Sync","Mutex open","LOW"},
{"ReleaseMutex","Sync","Mutex release","LOW"},
{"CreateEvent","Sync","Event","LOW"},
{"OpenEvent","Sync","Event open","LOW"},
{"SetEvent","Sync","Event signal","LOW"},
{"ResetEvent","Sync","Event reset","LOW"},
{"CreateSemaphore","Sync","Semaphore","LOW"},
{"CreateWaitableTimer","Sync","Timer","LOW"},
{"WaitForSingleObject","Sync","Wait","LOW"},
{"WaitForMultipleObjects","Sync","Wait","LOW"},
{"InitializeCriticalSection","Sync","Lock setup","LOW"},
{"EnterCriticalSection","Sync","Lock","LOW"},
{"LeaveCriticalSection","Sync","Lock","LOW"},
{"InitializeSRWLock","Sync","Lock setup","LOW"},
{"AcquireSRWLockExclusive","Sync","Lock","LOW"},
{"ReleaseSRWLockExclusive","Sync","Lock","LOW"},

               
{"IsDebuggerPresent","Info","Anti-debug","HIGH"},
{"CheckRemoteDebuggerPresent","Info","Anti-debug","HIGH"},
{"DebugActiveProcess","Info","Attach debugger","HIGH"},
{"OutputDebugString","Info","Debugger probe","LOW"},
{"NtQueryInformationProcess","Info","ProcessDebugPort","HIGH"},
{"ZwQueryInformationProcess","Info","ProcessDebugPort","HIGH"},
{"NtQuerySystemInformation","Info","System enumeration","MEDIUM"},
{"ZwQuerySystemInformation","Info","System enumeration","MEDIUM"},
{"GetVersion","Info","OS version","LOW"},
{"GetVersionEx","Info","OS version","LOW"},
{"RtlGetVersion","Info","OS version","LOW"},
{"GetComputerName","Info","Host identity","LOW"},
{"GetUserName","Info","User identity","LOW"},
{"GetSystemInfo","Info","Hardware probe","LOW"},
{"GetNativeSystemInfo","Info","Hardware probe","LOW"},
{"IsWow64Process","Info","Architecture probe","LOW"},
{"GlobalMemoryStatusEx","Info","Memory probe","LOW"},
{"GetDiskFreeSpaceEx","Info","Disk probe","LOW"},
{"GetVolumeInformation","Info","Disk fingerprint","MEDIUM"},
{"GetSystemMetrics","Info","Display probe","LOW"},
{"GetEnvironmentVariable","Info","Environment probe","LOW"},
{"GetEnvironmentStrings","Info","Environment probe","LOW"},
{"GetWindowsDirectory","Info","System paths","LOW"},
{"GetSystemDirectory","Info","System paths","LOW"},
{"GetForegroundWindow","Info","Window focus","LOW"},
{"FindWindow","Info","Window search","LOW"},
{"GetWindowText","Info","Window text","LOW"},
{"MessageBox","Info","User dialog","LOW"},
{"GetAsyncKeyState","Info","Keyboard state","MEDIUM"},
{"GetKeyState","Info","Keyboard state","MEDIUM"},
{"GetKeyboardState","Info","Keyboard state","MEDIUM"},
{"MapVirtualKey","Info","Key translation","LOW"},
{"SetWindowsHookEx","Info","Hook installation","HIGH"},
{"UnhookWindowsHookEx","Info","Hook removal","LOW"},
{"OpenClipboard","Info","Clipboard access","MEDIUM"},
{"GetClipboardData","Info","Clipboard read","MEDIUM"},
{"SetClipboardViewer","Info","Clipboard watch","LOW"},
{"AddClipboardFormatListener","Info","Clipboard watch","LOW"},
{"GetDC","Info","Display context","LOW"},
{"GetDCEx","Info","Display context","LOW"},
{"GetWindowDC","Info","Display context","LOW"},
{"BitBlt","Info","Bitmap copy","MEDIUM"},
{"GetDIBits","Info","Bitmap read","MEDIUM"},
{"GetBitmapBits","Info","Bitmap read","MEDIUM"},
{"CreateCompatibleDC","Info","GDI setup","LOW"},
{"CreateCompatibleBitmap","Info","GDI setup","LOW"},
{"OpenProcessToken","Info","Token access","MEDIUM"},
{"OpenThreadToken","Info","Token access","MEDIUM"},
{"AdjustTokenPrivileges","Info","Privilege escalation","HIGH"},
{"LookupPrivilegeValue","Info","Privilege lookup","MEDIUM"},
{"DuplicateTokenEx","Info","Token duplication","HIGH"},
{"ImpersonateNamedPipeClient","Info","Impersonation","HIGH"},
{"EnumSystemFirmwareTables","Info","Hardware probe","LOW"},
{"GetTickCount","Info","Timing probe","LOW"},
{"GetTickCount64","Info","Timing probe","LOW"},
{"QueryPerformanceCounter","Info","Timing probe","LOW"},
{"SetUnhandledExceptionFilter","Info","Exception hook","LOW"},
{"GetLastError","Info","Error state","LOW"},
{"SetLastError","Info","Error state","LOW"},

         
{"CryptAcquireContext","Crypto","Crypto init","MEDIUM"},
{"CryptCreateHash","Crypto","Hashing","MEDIUM"},
{"CryptHashData","Crypto","Hashing","MEDIUM"},
{"CryptDeriveKey","Crypto","Key derivation","HIGH"},
{"CryptEncrypt","Crypto","Encryption","HIGH"},
{"CryptDecrypt","Crypto","Decryption","MEDIUM"},
{"CryptGenRandom","Crypto","RNG","LOW"},
{"CryptDestroyKey","Crypto","Key cleanup","LOW"},
{"CryptReleaseContext","Crypto","Crypto cleanup","LOW"},
{"BCryptOpenAlgorithmProvider","Crypto","CNG init","MEDIUM"},
{"BCryptGenerateSymmetricKey","Crypto","Key generation","HIGH"},
{"BCryptEncrypt","Crypto","Encryption","HIGH"},
{"BCryptDecrypt","Crypto","Decryption","MEDIUM"},
{"BCryptHashData","Crypto","Hashing","MEDIUM"},
{"BCryptGenRandom","Crypto","RNG","LOW"},
{"BCryptCloseAlgorithmProvider","Crypto","CNG cleanup","LOW"},
{"CryptProtectData","Crypto","DPAPI protect","MEDIUM"},
{"CryptUnprotectData","Crypto","DPAPI unprotect","MEDIUM"},
};

static const char *g_cat_colors[] =
{
    "Process","#e0554f",
    "Memory","#d44f8a",
    "Thread","#e0863c",
    "Registry","#b06fd4",
    "File","#58b98c",
    "Network","#4cb8d4",
    "Service","#c9b454",
    "Sync","#8b8fa8",
    "Info","#9aa4ad",
    "Crypto","#d47fb0",
    "Other","#8a8a8a",
    nullptr,
};

static const char *g_resolvers[] =
{
    "GetProcAddress","LoadLibraryA","LoadLibraryW","LoadLibraryExA",
    "LoadLibraryExW","LdrLoadDll","LdrGetProcedureAddress",
    "LdrGetProcedureAddressEx",nullptr,
};

const ApiClass *lookup_api(const std::string &name)
{
    static std::unordered_map<std::string, ApiClass> by_exact;
    static std::unordered_map<std::string, ApiClass> by_lower;
    static std::once_flag once;
    std::call_once(once, []
    {
        for (const auto &r : g_tbl)
        {
            ApiClass c = { r.cat, r.sub, r.risk };
            by_exact[r.n] = c;
            std::string lo = r.n;
            for (auto &ch : lo) ch = (char)tolower((unsigned char)ch);
            by_lower[lo] = c;
        }
    });

    auto it = by_exact.find(name);
    if (it != by_exact.end()) return &it->second;

                                                                                
    if (name.size() > 3)
    {
        char last = name[name.size() - 1];
        if (last == 'W' || last == 'A')
        {
            std::string base = name.substr(0, name.size() - 1);
            it = by_exact.find(base);
            if (it != by_exact.end()) return &it->second;
        }
        std::string lo = name;
        for (auto &ch : lo) ch = (char)tolower((unsigned char)ch);
        it = by_lower.find(lo);
        if (it != by_lower.end()) return &it->second;
    }
    return nullptr;
}

const char *category_color(const std::string &cat)
{
    for (int i = 0; g_cat_colors[i]; i += 2)
        if (cat == g_cat_colors[i]) return g_cat_colors[i + 1];
    return "#8a8a8a";
}

const char **category_order(int &count)
{
    count = 11;                                                       
    return g_cat_colors;                                                         
}

bool is_resolver(const std::string &name)
{
    for (int i = 0; g_resolvers[i]; i++)
        if (name == g_resolvers[i]) return true;
    return false;
}

static std::vector<PatternDef> build_patterns()
{
    auto g = [](std::initializer_list<std::string> apis, int m)
    {
        PatGroup pg; pg.apis = apis; pg.min_match = m; return pg;
    };

    std::vector<PatternDef> v;
    v.push_back({"dyn_resolve","Runtime API resolution","HIGH",
        "The binary resolves function addresses at runtime instead of using the import table, a common way to hide what it actually calls.",
        "Trace the strings handed to GetProcAddress / LdrLoadDll and log every resolved address.",
        { g({"GetProcAddress","LdrGetProcedureAddress","LdrGetProcedureAddressEx"},1),
          g({"LoadLibraryA","LoadLibraryW","LoadLibraryExA","LoadLibraryExW","LdrLoadDll"},1) }});

    v.push_back({"proc_create","Process creation","HIGH",
        "Creates or launches other processes.",
        "Monitor child process events and review the command lines being passed.",
        { g({"CreateProcessA","CreateProcessW","CreateProcessAsUserA","CreateProcessAsUserW",
             "CreateProcessWithLogonW","CreateProcessWithTokenW","WinExec",
             "ShellExecuteA","ShellExecuteW","ShellExecuteExA","ShellExecuteExW"},1) }});

    v.push_back({"proc_enum","Process enumeration","MEDIUM",
        "Walks the running process list, usually to find an injection or analysis target.",
        "Check which process names the code compares against.",
        { g({"CreateToolhelp32Snapshot","Process32First","Process32FirstW","Process32Next",
             "Process32NextW","EnumProcesses","NtQuerySystemInformation",
             "ZwQuerySystemInformation"},1) }});

    v.push_back({"file_enum","File system enumeration","LOW",
        "Iterates files or directories, typical of file discovery stages.",
        "Review the search paths and extensions being matched.",
        { g({"FindFirstFileA","FindFirstFileW","FindFirstFileExA","FindNextFileA",
             "FindNextFileW","NtQueryDirectoryFile"},1) }});

    v.push_back({"hollowing","Process hollowing","CRITICAL",
        "Classic hollowing recipe: create a suspended process, unmap or overwrite its image, then resume it.",
        "Watch for WriteProcessMemory into a freshly created process and unmatched image sections.",
        { g({"CreateProcessA","CreateProcessW","CreateProcessAsUserA","CreateProcessAsUserW",
             "NtCreateUserProcess"},1),
          g({"NtUnmapViewOfSection","ZwUnmapViewOfSection"},1),
          g({"WriteProcessMemory","NtWriteVirtualMemory","ZwWriteVirtualMemory",
             "NtMapViewOfSection","ZwMapViewOfSection"},1),
          g({"ResumeThread","NtResumeThread","ZwResumeThread","SetThreadContext"},1) }});

    v.push_back({"dll_inject","Classic DLL injection","CRITICAL",
        "Allocates memory in another process, writes a path or stub there and spins up a remote thread to run it.",
        "Correlate OpenProcess + VirtualAllocEx + WriteProcessMemory + CreateRemoteThread sequences in the same function.",
        { g({"OpenProcess","NtOpenProcess","ZwOpenProcess"},1),
          g({"VirtualAllocEx","VirtualAlloc","NtAllocateVirtualMemory","ZwAllocateVirtualMemory"},1),
          g({"WriteProcessMemory","NtWriteVirtualMemory","ZwWriteVirtualMemory"},1),
          g({"CreateRemoteThread","CreateRemoteThreadEx","NtCreateThreadEx","RtlCreateUserThread"},1) }});

    v.push_back({"apc_inject","APC injection","CRITICAL",
        "Queues a user-mode APC into a target thread so the injected code runs when the thread alerts.",
        "Look for QueueUserAPC right after writing memory into a foreign process.",
        { g({"OpenProcess","NtOpenProcess","ZwOpenProcess"},1),
          g({"VirtualAllocEx","VirtualAlloc","NtAllocateVirtualMemory"},1),
          g({"WriteProcessMemory","NtWriteVirtualMemory","ZwWriteVirtualMemory"},1),
          g({"QueueUserAPC","QueueUserAPC2","NtQueueApcThread","NtQueueApcThreadEx"},1) }});

    v.push_back({"thread_hijack","Thread hijacking","CRITICAL",
        "Suspends a thread, swaps its register context to point at injected code and resumes it.",
        "Flag GetThreadContext / SetThreadContext pairs against threads the process does not own.",
        { g({"SuspendThread","NtSuspendThread","ZwSuspendThread"},1),
          g({"GetThreadContext","NtGetContextThread"},1),
          g({"SetThreadContext","NtSetContextThread"},1),
          g({"ResumeThread","NtResumeThread","ZwResumeThread"},1) }});

    v.push_back({"mem_inject","Cross-process memory write","CRITICAL",
        "Writes directly into the address space of another process and triggers execution there.",
        "Any WriteProcessMemory against a handle opened with PROCESS_VM_WRITE deserves a closer look.",
        { g({"OpenProcess","NtOpenProcess","ZwOpenProcess"},1),
          g({"WriteProcessMemory","NtWriteVirtualMemory","ZwWriteVirtualMemory"},1),
          g({"CreateRemoteThread","CreateRemoteThreadEx","NtCreateThreadEx","RtlCreateUserThread",
             "ResumeThread","NtResumeThread","SetThreadContext","NtSetContextThread"},1) }});

    v.push_back({"mem_scrape","Process memory scraping","HIGH",
        "Reads memory out of other processes, seen in credential theft and game/memory hackers alike.",
        "Identify the target process and what the reader does with the buffer.",
        { g({"OpenProcess","NtOpenProcess","ZwOpenProcess"},1),
          g({"ReadProcessMemory","NtReadVirtualMemory","ZwReadVirtualMemory",
             "Toolhelp32ReadProcessMemory"},1) }});

    v.push_back({"self_unpack","Self-modifying code setup","MEDIUM",
        "Allocates executable memory and rewrites it at runtime, which usually means unpacking or a staged loader.",
        "Dump the allocated region once it becomes executable.",
        { g({"VirtualAlloc","VirtualProtect","VirtualProtectEx","FlushInstructionCache",
             "RtlMoveMemory","NtProtectVirtualMemory"},3) }});

    v.push_back({"keylog","Keylogging","HIGH",
        "Installs a keyboard hook or polls key state to capture user input.",
        "Check where the captured keys are stored or sent.",
        { g({"SetWindowsHookExA","SetWindowsHookExW"},1),
          g({"GetAsyncKeyState","GetKeyState","MapVirtualKeyA","MapVirtualKeyW","GetKeyboardState"},1) }});

    v.push_back({"kb_mon","Keyboard state polling","MEDIUM",
        "Repeatedly reads the keyboard state without installing a hook.",
        "Benign tools do this too, but in combination with network sends it is a red flag.",
        { g({"GetAsyncKeyState","GetKeyState","GetKeyboardState"},2) }});

    v.push_back({"anti_debug","Anti-debugging checks","MEDIUM",
        "Probes for a debugger using classic user-mode and native checks.",
        "Patch or hook the check and observe what the code does when it passes.",
        { g({"IsDebuggerPresent","CheckRemoteDebuggerPresent","NtQueryInformationProcess",
             "ZwQueryInformationProcess","DebugActiveProcess","OutputDebugStringA",
             "OutputDebugStringW"},1) }});

    v.push_back({"anti_debug_multi","Layered anti-debugging","HIGH",
        "Multiple independent debugger checks in one routine, a strong sign of deliberately hardened code.",
        "Consider running under a kernel debugger or an emulator that hides these artifacts.",
        { g({"IsDebuggerPresent","CheckRemoteDebuggerPresent","NtQueryInformationProcess",
             "ZwQueryInformationProcess","DebugActiveProcess","OutputDebugStringA",
             "OutputDebugStringW"},2) }});

    v.push_back({"sys_recon","System information discovery","MEDIUM",
        "Collects host details (name, user, hardware, disks) that feed sandbox or target profiling.",
        "Compare the collected fields against known VM and sandbox fingerprints.",
        { g({"GetComputerNameA","GetComputerNameW","GetUserNameA","GetUserNameW",
             "GetSystemInfo","GetNativeSystemInfo","GlobalMemoryStatusEx",
             "GetDiskFreeSpaceExA","GetDiskFreeSpaceExW","GetVolumeInformationA",
             "GetVolumeInformationW","GetSystemMetrics","GetAdaptersInfo",
             "GetVersionExA","GetVersionExW","RtlGetVersion","GetEnvironmentVariableA",
             "GetEnvironmentVariableW","IsWow64Process"},3) }});

    v.push_back({"persistence_reg","Registry-based persistence","HIGH",
        "Opens or creates registry keys and writes values into them, the standard Run-key / service persistence shape.",
        "Check whether the value written resolves to an executable path.",
        { g({"RegOpenKeyExA","RegOpenKeyExW","RegCreateKeyExA","RegCreateKeyExW",
             "NtCreateKey","NtOpenKey"},1),
          g({"RegSetValueExA","RegSetValueExW","NtSetValueKey"},1) }});

    v.push_back({"service_manip","Service manipulation","HIGH",
        "Talks to the service control manager to install, reconfigure or start services.",
        "Verify the service binary path and start type being written.",
        { g({"OpenSCManagerA","OpenSCManagerW"},1),
          g({"CreateServiceA","CreateServiceW","StartServiceA","StartServiceW",
             "ChangeServiceConfigA","ChangeServiceConfigW"},1) }});

    v.push_back({"driver_load","Driver loading","HIGH",
        "Loads or unloads a kernel driver, a privileged operation most software never needs.",
        "Trace the registry Configuration path passed to the loader.",
        { g({"NtLoadDriver","ZwLoadDriver","NtUnloadDriver"},1) }});

    v.push_back({"net_c2","Raw socket C2 channel","HIGH",
        "Sets up its own socket, connects out and exchanges data without any HTTP helper API.",
        "Capture the traffic and recover the command protocol.",
        { g({"WSAStartup","socket","WSASocketA","WSASocketW"},1),
          g({"connect","WSAConnect"},1),
          g({"send","recv","sendto","recvfrom","WSASend","WSARecv"},1) }});

    v.push_back({"http_fetch","HTTP fetching","MEDIUM",
        "Uses WinINet or WinHTTP to talk to a web endpoint.",
        "Record the URLs and headers the code builds.",
        { g({"InternetOpenA","InternetOpenW","WinHttpOpen"},1),
          g({"InternetOpenUrlA","InternetOpenUrlW","HttpOpenRequestA","HttpOpenRequestW",
             "HttpSendRequestA","HttpSendRequestW","WinHttpSendRequest"},1) }});

    v.push_back({"download_drop","Download and drop","HIGH",
        "Downloads content straight to disk, the classic downloader behavior.",
        "Watch the file it writes and what executes it afterwards.",
        { g({"URLDownloadToFileA","URLDownloadToFileW","URLDownloadToCacheFileA",
             "URLDownloadToCacheFileW"},1) }});

    v.push_back({"dns_res","DNS resolution","MEDIUM",
        "Resolves host names before or alongside network activity.",
        "The queried names often reveal the C2 infrastructure.",
        { g({"getaddrinfo","GetAddrInfoW","gethostbyname","DnsQuery_A","DnsQuery_W",
             "DnsQueryEx"},1) }});

    v.push_back({"screen_cap","Screen capture","MEDIUM",
        "Copies the screen or a window into a bitmap, used for surveillance and for exfiltration staging.",
        "Look for where the captured bitmap is encoded or sent.",
        { g({"GetDC","GetWindowDC","GetDCEx","CreateDCA","CreateDCW"},1),
          g({"BitBlt","GetDIBits","GetBitmapBits"},1) }});

    v.push_back({"clip_mon","Clipboard monitoring","MEDIUM",
        "Reads or watches clipboard contents, a quiet way to grab copied credentials or crypto wallet addresses.",
        "Check whether clipboard data is forwarded anywhere.",
        { g({"OpenClipboard","GetClipboardData","SetClipboardViewer",
             "AddClipboardFormatListener"},2) }});

    v.push_back({"token_manip","Token / privilege manipulation","HIGH",
        "Adjusts privileges or impersonates tokens to escalate what it can do.",
        "Log the privilege names being enabled (SeDebugPrivilege is the usual suspect).",
        { g({"OpenProcessToken","OpenThreadToken","AdjustTokenPrivileges",
             "LookupPrivilegeValueA","LookupPrivilegeValueW","CreateProcessWithTokenW",
             "CreateProcessWithLogonW","ImpersonateNamedPipeClient","DuplicateTokenEx",
             "SetTokenInformation"},2) }});

    v.push_back({"crypto_use","Cryptographic operations","MEDIUM",
        "Runs symmetric crypto through the CSP / CNG interfaces.",
        "In ransomware this sits right next to file enumeration and key deletion.",
        { g({"CryptAcquireContextA","CryptAcquireContextW","BCryptOpenAlgorithmProvider",
             "NCryptOpenStorageProvider"},1),
          g({"CryptEncrypt","CryptDecrypt","BCryptEncrypt","BCryptDecrypt","CryptHashData",
             "CryptDeriveKey","BCryptGenerateSymmetricKey"},1) }});

    v.push_back({"file_stomp","Anti-forensics on files","MEDIUM",
        "Rewrites timestamps or file attributes to make the drop harder to trace.",
        "Compare the written times against actual compile-time artifacts.",
        { g({"SetFileTime","SetFileAttributesA","SetFileAttributesW","MoveFileExA",
             "MoveFileExW"},1) }});

    v.push_back({"self_delete","Self-deletion cleanup","MEDIUM",
        "Resolves its own path and deletes or moves itself away after finishing.",
        "Common in droppers that do not want to be collected.",
        { g({"GetModuleFileNameA","GetModuleFileNameW"},1),
          g({"DeleteFileA","DeleteFileW"},1) }});

    v.push_back({"mutex_single","Single-instance mutex","LOW",
        "Creates or opens a named mutex, usually to avoid running twice.",
        "The mutex name itself is a useful IOC.",
        { g({"CreateMutexA","CreateMutexW","CreateMutexExA","CreateMutexExW",
             "OpenMutexA","OpenMutexW"},1) }});

    return v;
}

const std::vector<PatternDef> &patterns()
{
    static std::vector<PatternDef> v = build_patterns();
    return v;
}

}                  
