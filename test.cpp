#include <windows.h>
#include <fstream>
#include <string>
#include <vector>

#ifdef _WIN64
#ifdef _DEBUG
#include <mmLoaderShellCode-x64-Debug.h>
#else
#include <mmLoaderShellCode-x64-Release.h>
#endif
#else
#ifdef _DEBUG
#include <mmLoaderShellCode-x86-Debug.h>
#else
#include <mmLoaderShellCode-x86-Release.h>
#endif
#endif

void EnableDebugPriv()
{
    HANDLE hToken;
    LUID luid;
    TOKEN_PRIVILEGES tkp;

    OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hToken);

    LookupPrivilegeValue(NULL, SE_DEBUG_NAME, &luid);

    tkp.PrivilegeCount = 1;
    tkp.Privileges[0].Luid = luid;
    tkp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

    AdjustTokenPrivileges(hToken, false, &tkp, sizeof(tkp), NULL, NULL);

    CloseHandle(hToken);
}

std::string getMemDllFile(const std::string &dll)
{
	std::fstream fs(dll, std::ios::in | std::ios::binary);
	if (fs.is_open() == false)
		return "";

	fs.seekg(0, std::ios::end);
	size_t sz = fs.tellg();
	fs.seekg(0, std::ios::beg);
	std::vector<unsigned char> buffer(sz);
	fs.read((char *)buffer.data(), sz);
	fs.close();
    return std::string((char *)buffer.data(), sz);
}

typedef NTSTATUS(NTAPI *type_NtSetInformationProcess)(
    IN HANDLE ProcessHandle,
    IN PROCESS_INFORMATION_CLASS ProcessInformationClass,
    IN PVOID ProcessInformation,
    IN ULONG ProcessInformationLength);

BOOL SetRemoteProcessMitigationPolicy(
    DWORD targetPid,
    PROCESS_MITIGATION_POLICY MitigationPolicy,
    PVOID lpBuffer,
    SIZE_T dwLength)
{
    BOOL result = FALSE;
    HANDLE proc = OpenProcess(PROCESS_ALL_ACCESS | PROCESS_SET_INFORMATION, FALSE, targetPid);
    if (proc != NULL)
    {
        type_NtSetInformationProcess NtSetInformationProcess =
            (type_NtSetInformationProcess)GetProcAddress(GetModuleHandle("ntdll.dll"), "NtSetInformationProcess");

        uint64_t policy = *(DWORD *)lpBuffer;
        policy = policy << 32;
        policy += (DWORD)MitigationPolicy;
        
        NTSTATUS ret = NtSetInformationProcess(
            proc,
            (PROCESS_INFORMATION_CLASS)0x34, // For ProcessMitigationPolicy value
            &policy,
            sizeof(policy));

        if (ret == 0)
            result = TRUE;

        CloseHandle(proc);
    }

    return result;
}

int main(int argc, char* argv[])
{
    int result = -1;

    EnableDebugPriv();

    std::string strMemDllFile = getMemDllFile("testdll.dll");
    size_t dllSize = strMemDllFile.size();
    if (dllSize == 0)
        return result;
    
    int targetProcessId = std::atoi(argv[1]);

    PROCESS_MITIGATION_DYNAMIC_CODE_POLICY dynamicCode = {0};
    SetRemoteProcessMitigationPolicy(
        targetProcessId,
        ProcessDynamicCodePolicy,
        &dynamicCode, sizeof(dynamicCode));

    HANDLE hProcess = OpenProcess(PROCESS_ALL_ACCESS, FALSE, targetProcessId);
    if (hProcess == NULL)
        return result;

    LPVOID pfn_mmLoaderThread = VirtualAllocEx(hProcess, NULL, sizeof(mmLoaderShellCode), MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    LPVOID pMemDllFile = VirtualAllocEx(hProcess, NULL, dllSize, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (pfn_mmLoaderThread == NULL || pMemDllFile == NULL)
        goto cleanup;

    SIZE_T bytesWritten = 0;
    if (!WriteProcessMemory(hProcess, pfn_mmLoaderThread, mmLoaderShellCode, sizeof(mmLoaderShellCode), &bytesWritten))
        goto cleanup;
    
    bytesWritten = 0;
    if (!WriteProcessMemory(hProcess, pMemDllFile, strMemDllFile.c_str(), strMemDllFile.size(), &bytesWritten))
        goto cleanup;

    HANDLE hThread = CreateRemoteThread(hProcess, NULL, 0, (LPTHREAD_START_ROUTINE)pfn_mmLoaderThread, pMemDllFile, 0, NULL);
    if (hThread)
    {
        result = 0;
        WaitForSingleObject(hThread, INFINITE);
        CloseHandle(hThread);
    }

cleanup:
    if (result != 0)
    {
        if (pfn_mmLoaderThread)
            VirtualFreeEx(hProcess, pfn_mmLoaderThread, 0, MEM_RELEASE);
        if (pMemDllFile)
            VirtualFreeEx(hProcess, pMemDllFile, 0, MEM_RELEASE);
    }
    if (hProcess)
        CloseHandle(hProcess);
    return 0;
}