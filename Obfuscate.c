#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <tlhelp32.h>
#include <intrin.h>
#include <winternl.h>
#include <iphlpapi.h>
#include <wintrust.h>
#include <softpub.h>
#include <tchar.h>

typedef struct _SYSTEM_BASIC_INFORMATION {
    BYTE Reserved1[4];
    PVOID Reserved2[3];
    ULONG_PTR NumberOfProcessors;
} SYSTEM_BASIC_INFORMATION;

typedef NTSTATUS (WINAPI *NtQuerySystemInformation_t)(
    int SystemInformationClass,
    PVOID SystemInformation,
    ULONG SystemInformationLength,
    PULONG ReturnLength
);

typedef struct _VM_DETECT_RESULTS {
    int vm_detected;
    char vm_type[64];
} VM_DETECT_RESULTS;

int CheckRegistryKeys() {
    HKEY hKey;
    DWORD regValue;
    DWORD regSize = sizeof(DWORD);
    
    if (RegOpenKeyEx(HKEY_LOCAL_MACHINE, TEXT("SYSTEM\\CurrentControlSet\\Control\\SystemInformation"), 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
        if (RegQueryValueEx(hKey, TEXT("SystemProduct"), NULL, NULL, (LPBYTE)&regValue, &regSize) == ERROR_SUCCESS) {
            RegCloseKey(hKey);
            return 1;
        }
        RegCloseKey(hKey);
    }
    
    if (RegOpenKeyEx(HKEY_LOCAL_MACHINE, TEXT("HARDWARE\\DESCRIPTION\\System"), 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
        if (RegQueryValueEx(hKey, TEXT("SystemBiosVersion"), NULL, NULL, (LPBYTE)&regValue, &regSize) == ERROR_SUCCESS) {
            RegCloseKey(hKey);
            return 1;
        }
        RegCloseKey(hKey);
    }
    
    return 0;
}

int CheckProcessNames() {
    HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    PROCESSENTRY32 pe32;
    pe32.dwSize = sizeof(PROCESSENTRY32);
    
    if (Process32First(hSnapshot, &pe32)) {
        do {
            char* suspiciousProcesses[] = {
                "vboxservice.exe",
                "vboxtray.exe",
                "vmtoolsd.exe",
                "vmwaretray.exe",
                "vmwareuser.exe",
                "prl_cc.exe",
                "prl_tools.exe",
                "xenservice.exe",
                "qemu-ga.exe",
                NULL
            };
            
            for (int i = 0; suspiciousProcesses[i] != NULL; i++) {
                if (strstr(pe32.szExeFile, suspiciousProcesses[i]) != NULL) {
                    CloseHandle(hSnapshot);
                    return 1;
                }
            }
        } while (Process32Next(hSnapshot, &pe32));
    }
    
    CloseHandle(hSnapshot);
    return 0;
}

int CheckFilesAndDirectories() {
    char* suspiciousPaths[] = {
        "C:\\Program Files\\Oracle\\VirtualBox Guest Additions",
        "C:\\Program Files\\VMware\\VMware Tools",
        "C:\\Program Files\\Parallels\\Parallels Tools",
        "C:\\Windows\\System32\\drivers\\VBoxMouse.sys",
        "C:\\Windows\\System32\\drivers\\VBoxGuest.sys",
        "C:\\Windows\\System32\\drivers\\VBoxSF.sys",
        "C:\\Windows\\System32\\drivers\\vmmouse.sys",
        "C:\\Windows\\System32\\drivers\\vmhgfs.sys",
        "C:\\Windows\\System32\\drivers\\vmx86.sys",
        "C:\\Windows\\System32\\drivers\\prl_fs.sys",
        "C:\\Windows\\System32\\drivers\\prl_boot.sys",
        "C:\\Windows\\System32\\drivers\\prl_vdf.sys",
        "C:\\Windows\\System32\\drivers\\prl_eth.sys",
        "C:\\Windows\\System32\\drivers\\xenevtchn.sys",
        "C:\\Windows\\System32\\drivers\\xennet.sys",
        "C:\\Windows\\System32\\drivers\\xenscsi.sys",
        NULL
    };
    
    for (int i = 0; suspiciousPaths[i] != NULL; i++) {
        if (GetFileAttributes(suspiciousPaths[i]) != INVALID_FILE_ATTRIBUTES) {
            return 1;
        }
    }
    
    return 0;
}

int CheckMacAddress() {
    PIP_ADAPTER_INFO pAdapterInfo;
    PIP_ADAPTER_INFO pAdapter = NULL;
    DWORD dwRetVal = 0;
    ULONG ulOutBufLen = sizeof(IP_ADAPTER_INFO);
    
    pAdapterInfo = (IP_ADAPTER_INFO *)malloc(sizeof(IP_ADAPTER_INFO));
    if (pAdapterInfo == NULL) {
        return 0;
    }
    
    if (GetAdaptersInfo(pAdapterInfo, &ulOutBufLen) == ERROR_BUFFER_OVERFLOW) {
        free(pAdapterInfo);
        pAdapterInfo = (IP_ADAPTER_INFO *)malloc(ulOutBufLen);
        if (pAdapterInfo == NULL) {
            return 0;
        }
    }
    
    if ((dwRetVal = GetAdaptersInfo(pAdapterInfo, &ulOutBufLen)) == NO_ERROR) {
        pAdapter = pAdapterInfo;
        while (pAdapter) {
            if (pAdapter->AddressLength == 6) {
                BYTE mac[6];
                for (int i = 0; i < 6; i++) {
                    mac[i] = pAdapter->Address[i];
                }
                
                if ((mac[0] == 0x08 && mac[1] == 0x00 && mac[2] == 0x27) ||
                    (mac[0] == 0x00 && mac[1] == 0x0C && mac[2] == 0x29) ||
                    (mac[0] == 0x00 && mac[1] == 0x1C && mac[2] == 0x42) ||
                    (mac[0] == 0x00 && mac[1] == 0x50 && mac[2] == 0x56) ||
                    (mac[0] == 0x00 && mac[1] == 0x05 && mac[2] == 0x69) ||
                    (mac[0] == 0x52 && mac[1] == 0x54 && mac[2] == 0x00)) {
                    free(pAdapterInfo);
                    return 1;
                }
            }
            pAdapter = pAdapter->Next;
        }
    }
    
    free(pAdapterInfo);
    return 0;
}

int CheckCPUID() {
    int cpuid_result[4];
    
    __cpuid(cpuid_result, 1);
    if ((cpuid_result[2] >> 31) & 1) {
        return 1;
    }
    
    __cpuid(cpuid_result, 0x40000000);
    if (cpuid_result[0] >= 0x40000000) {
        char vendor[13] = {0};
        memcpy(vendor, &cpuid_result[1], 4);
        memcpy(vendor + 4, &cpuid_result[3], 4);
        memcpy(vendor + 8, &cpuid_result[2], 4);
        
        if (strstr(vendor, "VMwareVMware") || 
            strstr(vendor, "Microsoft Hv") || 
            strstr(vendor, "KVMKVMKVM") || 
            strstr(vendor, "XenVMMXenVMM")) {
            return 1;
        }
    }
    
    return 0;
}

int CheckTiming() {
    LARGE_INTEGER freq, start, end;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&start);
    
    Sleep(100);
    
    QueryPerformanceCounter(&end);
    double elapsed = (double)(end.QuadPart - start.QuadPart) / freq.QuadPart;
    
    if (elapsed > 0.12) {
        return 1;
    }
    
    return 0;
}

int CheckMemorySize() {
    MEMORYSTATUSEX memStatus;
    memStatus.dwLength = sizeof(MEMORYSTATUSEX);
    
    if (GlobalMemoryStatusEx(&memStatus)) {
        DWORDLONG totalMemory = memStatus.ullTotalPhys / (1024 * 1024 * 1024);
        if (totalMemory < 4) {
            return 1;
        }
    }
    
    return 0;
}

int CheckHardwareDevices() {
    HDEVINFO devInfo;
    SP_DEVINFO_DATA devInfoData;
    DWORD i;
    
    devInfo = SetupDiGetClassDevs(NULL, NULL, NULL, DIGCF_PRESENT | DIGCF_ALLCLASSES);
    
    if (devInfo == INVALID_HANDLE_VALUE) {
        return 0;
    }
    
    devInfoData.cbSize = sizeof(SP_DEVINFO_DATA);
    
    for (i = 0; SetupDiEnumDeviceInfo(devInfo, i, &devInfoData); i++) {
        char hardwareId[1024] = {0};
        if (SetupDiGetDeviceRegistryProperty(devInfo, &devInfoData, SPDRP_HARDWAREID, NULL, (PBYTE)hardwareId, sizeof(hardwareId), NULL)) {
            if (strstr(hardwareId, "VEN_15AD") || 
                strstr(hardwareId, "VEN_80EE") || 
                strstr(hardwareId, "VEN_1AF4") || 
                strstr(hardwareId, "VEN_5853") || 
                strstr(hardwareId, "VEN_101E") || 
                strstr(hardwareId, "VEN_5414") || 
                strstr(hardwareId, "VEN_0780") || 
                strstr(hardwareId, "VEN_1AB8") || 
                strstr(hardwareId, "VEN_10DE") || 
                strstr(hardwareId, "VEN_1D0F")) {
                SetupDiDestroyDeviceInfoList(devInfo);
                return 1;
            }
        }
    }
    
    SetupDiDestroyDeviceInfoList(devInfo);
    return 0;
}

int CheckTSC() {
    LARGE_INTEGER freq, start, end;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&start);
    
    unsigned __int64 tsc1 = __rdtsc();
    Sleep(500);
    unsigned __int64 tsc2 = __rdtsc();
    
    QueryPerformanceCounter(&end);
    double elapsed = (double)(end.QuadPart - start.QuadPart) / freq.QuadPart;
    
    unsigned __int64 tscDiff = tsc2 - tsc1;
    double tscFreq = (double)tscDiff / elapsed;
    
    if (tscFreq < 2000000000.0 || tscFreq > 5000000000.0) {
        return 1;
    }
    
    return 0;
}

int CheckDriverObjects() {
    HKEY hKey;
    DWORD i = 0;
    char driverName[256];
    DWORD nameSize = sizeof(driverName);
    
    if (RegOpenKeyEx(HKEY_LOCAL_MACHINE, TEXT("SYSTEM\\CurrentControlSet\\Services"), 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
        while (RegEnumKeyEx(hKey, i++, driverName, &nameSize, NULL, NULL, NULL, NULL) == ERROR_SUCCESS) {
            if (strstr(driverName, "VBox") || 
                strstr(driverName, "vmware") || 
                strstr(driverName, "vmmemctl") || 
                strstr(driverName, "vmci") || 
                strstr(driverName, "vmx86") || 
                strstr(driverName, "prl") || 
                strstr(driverName, "xen") || 
                strstr(driverName, "qemu")) {
                RegCloseKey(hKey);
                return 1;
            }
            nameSize = sizeof(driverName);
        }
        RegCloseKey(hKey);
    }
    
    return 0;
}

int CheckSMBIOS() {
    DWORD bufferSize = 0;
    BYTE* buffer = NULL;
    
    GetSystemFirmwareTable('RSMB', 0, NULL, &bufferSize);
    if (bufferSize == 0) {
        return 0;
    }
    
    buffer = (BYTE*)malloc(bufferSize);
    if (buffer == NULL) {
        return 0;
    }
    
    if (GetSystemFirmwareTable('RSMB', 0, buffer, bufferSize) != bufferSize) {
        free(buffer);
        return 0;
    }
    
    if (strstr((char*)buffer, "VMware") || 
        strstr((char*)buffer, "VirtualBox") || 
        strstr((char*)buffer, "QEMU") || 
        strstr((char*)buffer, "Xen") || 
        strstr((char*)buffer, "innotek") || 
        strstr((char*)buffer, "Parallels")) {
        free(buffer);
        return 1;
    }
    
    free(buffer);
    return 0;
}

int CheckACPI() {
    HKEY hKey;
    DWORD regSize = 256;
    char regValue[256] = {0};
    
    if (RegOpenKeyEx(HKEY_LOCAL_MACHINE, TEXT("HARDWARE\\ACPI\\DSDT\\VBOX__\\VBOXBIOS"), 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
        RegCloseKey(hKey);
        return 1;
    }
    
    if (RegOpenKeyEx(HKEY_LOCAL_MACHINE, TEXT("HARDWARE\\ACPI\\FADT\\VBOX__\\VBOXBIOS"), 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
        RegCloseKey(hKey);
        return 1;
    }
    
    if (RegOpenKeyEx(HKEY_LOCAL_MACHINE, TEXT("HARDWARE\\ACPI\\RSDT\\VBOX__\\VBOXBIOS"), 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
        RegCloseKey(hKey);
        return 1;
    }
    
    if (RegOpenKeyEx(HKEY_LOCAL_MACHINE, TEXT("HARDWARE\\ACPI\\SSDT\\VBOX__\\VBOXBIOS"), 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
        RegCloseKey(hKey);
        return 1;
    }
    
    return 0;
}

int CheckDiskGeometry() {
    HANDLE hDevice;
    DISK_GEOMETRY diskGeometry;
    DWORD bytesReturned;
    
    hDevice = CreateFile("\\\\.\\PhysicalDrive0", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (hDevice == INVALID_HANDLE_VALUE) {
        return 0;
    }
    
    if (DeviceIoControl(hDevice, IOCTL_DISK_GET_DRIVE_GEOMETRY, NULL, 0, &diskGeometry, sizeof(diskGeometry), &bytesReturned, NULL)) {
        if (diskGeometry.BytesPerSector != 512 || diskGeometry.SectorsPerTrack != 63 || diskGeometry.TracksPerCylinder < 1) {
            CloseHandle(hDevice);
            return 1;
        }
    }
    
    CloseHandle(hDevice);
    return 0;
}


```c
int CheckWMIQueries() {
    HRESULT hres;
    hres = CoInitializeEx(0, COINIT_MULTITHREADED);
    if (FAILED(hres)) {
        return 0;
    }
    
    hres = CoInitializeSecurity(NULL, -1, NULL, NULL, RPC_C_AUTHN_LEVEL_DEFAULT, RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE, NULL);
    if (FAILED(hres) && hres != RPC_E_TOO_LATE) {
        CoUninitialize();
        return 0;
    }
    
    IWbemLocator *pLoc = NULL;
    hres = CoCreateInstance(CLSID_WbemLocator, 0, CLSCTX_INPROC_SERVER, IID_IWbemLocator, (LPVOID *)&pLoc);
    if (FAILED(hres)) {
        CoUninitialize();
        return 0;
    }
    
    IWbemServices *pSvc = NULL;
    hres = pLoc->ConnectServer(_bstr_t(L"ROOT\\CIMV2"), NULL, NULL, 0, NULL, 0, 0, &pSvc);
    if (FAILED(hres)) {
        pLoc->Release();
        CoUninitialize();
        return 0;
    }
    
    hres = CoSetProxyBlanket(pSvc, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, NULL, RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE);
    if (FAILED(hres)) {
        pSvc->Release();
        pLoc->Release();
        CoUninitialize();
        return 0;
    }
    
    IEnumWbemClassObject* pEnumerator = NULL;
    hres = pSvc->ExecQuery(bstr_t("WQL"), bstr_t("SELECT * FROM Win32_ComputerSystemProduct"), WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, NULL, &pEnumerator);
    if (FAILED(hres)) {
        pSvc->Release();
        pLoc->Release();
        CoUninitialize();
        return 0;
    }
    
    IWbemClassObject *pclsObj = NULL;
    ULONG uReturn = 0;
    
    while (pEnumerator) {
        HRESULT hr = pEnumerator->Next(WBEM_INFINITE, 1, &pclsObj, &uReturn);
        if (0 == uReturn) {
            break;
        }
        
        VARIANT vtProp;
        hr = pclsObj->Get(L"Vendor", 0, &vtProp, 0, 0);
        if (SUCCEEDED(hr) && vtProp.vt == VT_BSTR) {
            wstring vendor = vtProp.bstrVal;
            if (vendor.find(L"VMware") != wstring::npos || 
                vendor.find(L"VirtualBox") != wstring::npos || 
                vendor.find(L"Xen") != wstring::npos || 
                vendor.find(L"QEMU") != wstring::npos || 
                vendor.find(L"innotek") != wstring::npos || 
                vendor.find(L"Parallels") != wstring::npos) {
                VariantClear(&vtProp);
                pclsObj->Release();
                pEnumerator->Release();
                pSvc->Release();
                pLoc->Release();
                CoUninitialize();
                return 1;
            }
            VariantClear(&vtProp);
        }
        
        hr = pclsObj->Get(L"Name", 0, &vtProp, 0, 0);
        if (SUCCEEDED(hr) && vtProp.vt == VT_BSTR) {
            wstring name = vtProp.bstrVal;
            if (name.find(L"VMware") != wstring::npos || 
                name.find(L"VirtualBox") != wstring::npos || 
                name.find(L"Xen") != wstring::npos || 
                name.find(L"QEMU") != wstring::npos || 
                name.find(L"innotek") != wstring::npos || 
                name.find(L"Parallels") != wstring::npos) {
                VariantClear(&vtProp);
                pclsObj->Release();
                pEnumerator->Release();
                pSvc->Release();
                pLoc->Release();
                CoUninitialize();
                return 1;
            }
            VariantClear(&vtProp);
        }
        
        pclsObj->Release();
    }
    
    pEnumerator->Release();
    
    hres = pSvc->ExecQuery(bstr_t("WQL"), bstr_t("SELECT * FROM Win32_BIOS"), WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, NULL, &pEnumerator);
    if (FAILED(hres)) {
        pSvc->Release();
        pLoc->Release();
        CoUninitialize();
        return 0;
    }
    
    while (pEnumerator) {
        HRESULT hr = pEnumerator->Next(WBEM_INFINITE, 1, &pclsObj, &uReturn);
        if (0 == uReturn) {
            break;
        }
        
        VARIANT vtProp;
        hr = pclsObj->Get(L"SerialNumber", 0, &vtProp, 0, 0);
        if (SUCCEEDED(hr) && vtProp.vt == VT_BSTR) {
            wstring serial = vtProp.bstrVal;
            if (serial.find(L"VMware-") != wstring::npos || 
                serial.find(L"VirtualBox") != wstring::npos || 
                serial.find(L"Xen") != wstring::npos || 
                serial.find(L"QEMU") != wstring::npos) {
                VariantClear(&vtProp);
                pclsObj->Release();
                pEnumerator->Release();
                pSvc->Release();
                pLoc->Release();
                CoUninitialize();
                return 1;
            }
            VariantClear(&vtProp);
        }
        
        hr = pclsObj->Get(L"Version", 0, &vtProp, 0, 0);
        if (SUCCEEDED(hr) && vtProp.vt == VT_BSTR) {
            wstring version = vtProp.bstrVal;
            if (version.find(L"VMware") != wstring::npos || 
                version.find(L"VirtualBox") != wstring::npos || 
                version.find(L"Xen") != wstring::npos || 
                version.find(L"QEMU") != wstring::npos) {
                VariantClear(&vtProp);
                pclsObj->Release();
                pEnumerator->Release();
                pSvc->Release();
                pLoc->Release();
                CoUninitialize();
                return 1;
            }
            VariantClear(&vtProp);
        }
        
        pclsObj->Release();
    }
    
    pEnumerator->Release();
    pSvc->Release();
    pLoc->Release();
    CoUninitialize();
    return 0;
}

int CheckMouseActivity() {
    POINT currentPos, prevPos;
    int moveCount = 0;
    
    GetCursorPos(&prevPos);
    
    for (int i = 0; i < 10; i++) {
        Sleep(100);
        GetCursorPos(&currentPos);
        
        if (currentPos.x != prevPos.x || currentPos.y != prevPos.y) {
            moveCount++;
        }
        
        prevPos = currentPos;
    }
    
    if (moveCount < 2) {
        return 1;
    }
    
    return 0;
}

int CheckKeyboardActivity() {
    int keyCount = 0;
    
    for (int i = 0; i < 256; i++) {
        if (GetAsyncKeyState(i) & 0x8000) {
            keyCount++;
        }
    }
    
    if (keyCount == 0) {
        return 1;
    }
    
    return 0;
}

int CheckNetworkAdapters() {
    PIP_ADAPTER_INFO pAdapterInfo;
    PIP_ADAPTER_INFO pAdapter = NULL;
    DWORD dwRetVal = 0;
    ULONG ulOutBufLen = sizeof(IP_ADAPTER_INFO);
    
    pAdapterInfo = (IP_ADAPTER_INFO *)malloc(sizeof(IP_ADAPTER_INFO));
    if (pAdapterInfo == NULL) {
        return 0;
    }
    
    if (GetAdaptersInfo(pAdapterInfo, &ulOutBufLen) == ERROR_BUFFER_OVERFLOW) {
        free(pAdapterInfo);
        pAdapterInfo = (IP_ADAPTER_INFO *)malloc(ulOutBufLen);
        if (pAdapterInfo == NULL) {
            return 0;
        }
    }
    
    if ((dwRetVal = GetAdaptersInfo(pAdapterInfo, &ulOutBufLen)) == NO_ERROR) {
        pAdapter = pAdapterInfo;
        while (pAdapter) {
            if (strstr(pAdapter->Description, "VMware") || 
                strstr(pAdapter->Description, "VirtualBox") || 
                strstr(pAdapter->Description, "VBox") || 
                strstr(pAdapter->Description, "Hyper-V") || 
                strstr(pAdapter->Description, "Xen") || 
                strstr(pAdapter->Description, "QEMU") || 
                strstr(pAdapter->Description, "Red Hat") || 
                strstr(pAdapter->Description, "innotek") || 
                strstr(pAdapter->Description, "Parallels")) {
                free(pAdapterInfo);
                return 1;
            }
            pAdapter = pAdapter->Next;
        }
    }
    
    free(pAdapterInfo);
    return 0;
}


```c
int CheckSystemFirmware() {
    DWORD bufferSize = 0;
    BYTE* buffer = NULL;
    
    GetSystemFirmwareTable('ACPI', 0, NULL, &bufferSize);
    if (bufferSize == 0) {
        return 0;
    }
    
    buffer = (BYTE*)malloc(bufferSize);
    if (buffer == NULL) {
        return 0;
    }
    
    if (GetSystemFirmwareTable('ACPI', 0, buffer, bufferSize) != bufferSize) {
        free(buffer);
        return 0;
    }
    
    if (strstr((char*)buffer, "VMware") || 
        strstr((char*)buffer, "VirtualBox") || 
        strstr((char*)buffer, "QEMU") || 
        strstr((char*)buffer, "Xen") || 
        strstr((char*)buffer, "innotek") || 
        strstr((char*)buffer, "Parallels")) {
        free(buffer);
        return 1;
    }
    
    free(buffer);
    return 0;
}

int CheckDebuggers() {
    HMODULE hModule;
    
    hModule = GetModuleHandle("ntdll.dll");
    if (hModule != NULL) {
        FARPROC pNtQueryInformationProcess = GetProcAddress(hModule, "NtQueryInformationProcess");
        if (pNtQueryInformationProcess != NULL) {
            HANDLE hProcess = GetCurrentProcess();
            DWORD_PTR dwDebugPort = 0;
            
            NTSTATUS status = ((NTSTATUS(WINAPI*)(HANDLE, DWORD, PVOID, ULONG, PULONG))pNtQueryInformationProcess)(
                hProcess, 0x7, &dwDebugPort, sizeof(DWORD_PTR), NULL);
                
            if (status == 0 && dwDebugPort != 0) {
                return 1;
            }
        }
    }
    
    if (IsDebuggerPresent()) {
        return 1;
    }
    
    CONTEXT context;
    memset(&context, 0, sizeof(CONTEXT));
    context.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    
    if (GetThreadContext(GetCurrentThread(), &context)) {
        if (context.Dr0 != 0 || context.Dr1 != 0 || context.Dr2 != 0 || context.Dr3 != 0) {
            return 1;
        }
    }
    
    return 0;
}

int CheckVirtualizationInstructions() {
    int cpuid_result[4];
    
    __cpuid(cpuid_result, 1);
    if ((cpuid_result[2] >> 31) & 1) {
        return 1;
    }
    
    __cpuid(cpuid_result, 0x40000000);
    if (cpuid_result[0] >= 0x40000000) {
        char hypervisor[13] = {0};
        memcpy(hypervisor, &cpuid_result[1], 4);
        memcpy(hypervisor + 4, &cpuid_result[3], 4);
        memcpy(hypervisor + 8, &cpuid_result[2], 4);
        
        if (strlen(hypervisor) > 0) {
            return 1;
        }
    }
    
    return 0;
}

int CheckTimingDiscrepancies() {
    LARGE_INTEGER freq, start, end;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&start);
    
    Sleep(10);
    
    QueryPerformanceCounter(&end);
    double elapsed = (double)(end.QuadPart - start.QuadPart) / freq.QuadPart;
    
    if (elapsed > 0.015) {
        return 1;
    }
    
    return 0;
}

int CheckProcessorFeatures() {
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    
    if (si.dwNumberOfProcessors < 2) {
        return 1;
    }
    
    int cpuid_result[4];
    __cpuid(cpuid_result, 0x80000001);
    
    if (!(cpuid_result[3] >> 23) & 1) {
        return 1;
    }
    
    return 0;
}

int ObfuscateCode() {
    BYTE code[] = {
        0x68, 0x00, 0x00, 0x00, 0x00,  // push 0
        0x6A, 0x00,                    // push 0
        0x6A, 0x00,                    // push 0
        0x6A, 0x00,                    // push 0
        0xE8, 0x00, 0x00, 0x00, 0x00,  // call function
        0x83, 0xC4, 0x10,              // add esp, 10h
        0xC3                            // ret
    };
    
    for (int i = 0; i < sizeof(code); i++) {
        code[i] ^= 0x55;
    }
    
    for (int i = 0; i < sizeof(code); i++) {
        code[i] ^= 0x55;
    }
    
    return 0;
}

int AntiDebugTechniques() {
    CheckDebuggers();
    
    MEMORY_BASIC_INFORMATION mbi;
    VirtualQuery((LPCVOID)AntiDebugTechniques, &mbi, sizeof(mbi));
    
    if (mbi.Protect & PAGE_GUARD) {
        return 1;
    }
    
    HMODULE hKernel32 = GetModuleHandle("kernel32.dll");
    if (hKernel32) {
        FARPROC pOutputDebugString = GetProcAddress(hKernel32, "OutputDebugStringA");
        if (pOutputDebugString) {
            __try {
                ((void(WINAPI*)(LPCSTR))pOutputDebugString)("test");
            }
            __except(EXCEPTION_EXECUTE_HANDLER) {
                return 1;
            }
        }
    }
    
    return 0;
}

int ReverseEngineerProtection() {
    ObfuscateCode();
    
    int result = 0;
    
    result |= CheckRegistryKeys();
    result |= CheckProcessNames();
    result |= CheckFilesAndDirectories();
    result |= CheckMacAddress();
    result |= CheckCPUID();
    result |= CheckTiming();
    result |= CheckMemorySize();
    result |= CheckHardwareDevices();
    result |= CheckTSC();
    result |= CheckDriverObjects();
    result |= CheckSMBIOS();
    result |= CheckACPI();
    result |= CheckDiskGeometry();
    result |= CheckWMIQueries();
    result |= CheckMouseActivity();
    result |= CheckKeyboardActivity();
    result |= CheckNetworkAdapters();
    result |= CheckSystemFirmware();
    result |= CheckDebuggers();
    result |= CheckVirtualizationInstructions();
    result |= CheckTimingDiscrepancies();
    result |= CheckProcessorFeatures();
    result |= AntiDebugTechniques();
    
    return result;
}

int main() {
    VM_DETECT_RESULTS results = {0};
    
    if (ReverseEngineerProtection()) {
        results.vm_detected = 1;
        
        if (CheckRegistryKeys()) {
            strcpy(results.vm_type, "Registry Keys");
        }
        else if (CheckProcessNames()) {
            strcpy(results.vm_type, "Process Names");
        }
        else if (CheckFilesAndDirectories()) {
            strcpy(results.vm_type, "Files/Directories");
        }
        else if (CheckMacAddress()) {
            strcpy(results.vm_type, "MAC Address");
        }
        else if (CheckCPUID()) {
            strcpy(results.vm_type, "CPUID");
        }
        else if (CheckTiming()) {
            strcpy(results.vm_type, "Timing");
        }
        else if (CheckMemorySize()) {
            strcpy(results.vm_type, "Memory Size");
        }
        else if (CheckHardwareDevices()) {
            strcpy(results.vm_type, "Hardware Devices");
        }
        else if (CheckTSC()) {
            strcpy(results.vm_type, "TSC");
        }
        else if (CheckDriverObjects()) {
            strcpy(results.vm_type, "Driver Objects");
        }
        else if (CheckSMBIOS()) {
            strcpy(results.vm_type, "SMBIOS");
        }
        else if (CheckACPI()) {
            strcpy(results.vm_type, "ACPI");
        }
        else if (CheckDiskGeometry()) {
            strcpy(results.vm_type, "Disk Geometry");
        }
        else if (CheckWMIQueries()) {
            strcpy(results.vm_type, "WMI Queries");
        }
        else if (CheckMouseActivity()) {
            strcpy(results.vm_type, "Mouse Activity");
        }
        else if (CheckKeyboardActivity()) {
            strcpy(results.vm_type, "Keyboard Activity");
        }
        else if (CheckNetworkAdapters()) {
            strcpy(results.vm_type, "Network Adapters");
        }
        else if (CheckSystemFirmware()) {
            strcpy(results.vm_type, "System Firmware");
        }
        else if (CheckDebuggers()) {
            strcpy(results.vm_type, "Debuggers");
        }
        else if (CheckVirtualizationInstructions()) {
            strcpy(results.vm_type, "Virtualization Instructions");
        }
        else if (CheckTimingDiscrepancies()) {
            strcpy(results.vm_type, "Timing Discrepancies");
        }
        else if (CheckProcessorFeatures()) {
            strcpy(results.vm_type, "Processor Features");
        }
        else if (AntiDebugTechniques()) {
            strcpy(results.vm_type, "Anti-Debug Techniques");
        }
        else {
            strcpy(results.vm_type, "Unknown");
        }
        
        printf("VM detected: %s\n", results.vm_type);
        ExitProcess(1);
    }
    else {
        printf("No VM detected\n);
    }
}
