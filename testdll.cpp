#include <windows.h>

#ifdef _WIN64
//when x64 dll, please hook kernel32!RtlPcToFileHeader to return memory module base address
//this work can let code support c++ throw/catch
#endif

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved)
{
    switch (fdwReason)
    {
    case DLL_PROCESS_ATTACH:
        __try{
            int *p = nullptr;
            *p = 123;
        }
        __except(EXCEPTION_EXECUTE_HANDLER){
            OutputDebugStringA("testdll.dll loaded\n");
        }
        
        break;
    case DLL_THREAD_ATTACH:
    case DLL_THREAD_DETACH:
    case DLL_PROCESS_DETACH:
        break;
    }
    return TRUE;
}