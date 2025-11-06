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

int main()
{
    int result = -1;
    std::string strMemDllFile = getMemDllFile("testdll.dll");
    size_t dllSize = strMemDllFile.size();
    if (dllSize == 0)
        return result;

    HANDLE hProcess = OpenProcess(PROCESS_ALL_ACCESS, FALSE, GetCurrentProcessId());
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