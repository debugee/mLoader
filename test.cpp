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

DWORD getImageSize(LPVOID pPeModuleBuffer)
{
    PIMAGE_DOS_HEADER pImageDosHeader = (PIMAGE_DOS_HEADER)pPeModuleBuffer;
    PIMAGE_NT_HEADERS pImageNtHeader = (PIMAGE_NT_HEADERS)((LPBYTE)pPeModuleBuffer + pImageDosHeader->e_lfanew);
    return pImageNtHeader->OptionalHeader.SizeOfImage;
}

bool hasTLS(LPVOID pPeModuleBuffer) {
    PIMAGE_DOS_HEADER pDosHeader = (PIMAGE_DOS_HEADER)pPeModuleBuffer;
    if (pDosHeader->e_magic != IMAGE_DOS_SIGNATURE) {
        return false;
    }

    PIMAGE_NT_HEADERS pNtHeaders = (PIMAGE_NT_HEADERS)((LPBYTE)pPeModuleBuffer + pDosHeader->e_lfanew);
    if (pNtHeaders->Signature != IMAGE_NT_SIGNATURE) {
        return false;
    }

    if (pNtHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress == 0) {
        return false;
    }

    return true;
}

void* memfind(const void* haystack, size_t haystackSize, const void* needle, size_t needleSize) {
    if (!haystack || !needle || haystackSize == 0 || needleSize == 0 || needleSize > haystackSize) {
        return nullptr;
    }

    const uint8_t* haystackBytes = static_cast<const uint8_t*>(haystack);
    const uint8_t* needleBytes = static_cast<const uint8_t*>(needle);

    for (size_t i = 0; i <= haystackSize - needleSize; ++i) {
        if (std::memcmp(haystackBytes + i, needleBytes, needleSize) == 0) {
            return const_cast<uint8_t*>(haystackBytes + i);
        }
    }

    return nullptr;
}

void * getBasePtr(LPVOID pShellCode, size_t size)
{
    return memfind(pShellCode, size, "\x88\x77\x66\x55", 4);
}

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

//被注入进程会设置禁止动态生成代码的策略，导致申请可执行可写入内存失败
// PROCESS_MITIGATION_DYNAMIC_CODE_POLICY dcp = {};
// dcp.ProhibitDynamicCode = 1;
// SetProcessMitigationPolicy(ProcessDynamicCodePolicy,&dcp, sizeof(dcp));
//下面的pMapDll是为了解决这个问题而加的


int main()
{
    int result = -1;
    
    EnableDebugPriv();

    std::string strMemDllFile = getMemDllFile("testdll.dll");
    size_t dllSize = strMemDllFile.size();
    if (dllSize == 0)
        return result;
    
    if (hasTLS((LPVOID)strMemDllFile.data()))
        return result;

    DWORD imageSize = getImageSize((LPVOID)strMemDllFile.data());

    HANDLE hProcess = OpenProcess(PROCESS_ALL_ACCESS, FALSE, GetCurrentProcessId());
    if (hProcess == NULL)
        return result;

    LPVOID pfn_mmLoaderThread = VirtualAllocEx(hProcess, NULL, sizeof(mmLoaderShellCode), MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    LPVOID pMemDllFile = VirtualAllocEx(hProcess, NULL, dllSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    LPVOID pMapDll = VirtualAllocEx(hProcess, NULL, imageSize, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (pfn_mmLoaderThread == NULL || pMemDllFile == NULL || pMapDll == NULL)
        goto cleanup;

    SIZE_T bytesWritten = 0;
    //主动申请一块执行内存pMapDll，把dll映射到这块内存
    //这样可以避免中被注入进程无法申请可以执行且可以写的内存页
    void *pInstBase = getBasePtr(mmLoaderShellCode, sizeof(mmLoaderShellCode));
    memcpy(pInstBase, &pMapDll, sizeof(void *));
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
        if (pMapDll)
            VirtualFreeEx(hProcess, pMapDll, 0, MEM_RELEASE);
    }
    if (hProcess)
        CloseHandle(hProcess);
    return 0;
}