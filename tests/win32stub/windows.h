/* windows.h — 最小 Win32 桩头（仅供本机语法检查，非 Windows 构建使用）。
 *
 * 用途：Linux 本机无 windows.h 时，以
 *   gcc -fsyntax-only -D_WIN32 -Itests/win32stub ... src/engine/windows.c
 * 对 windows.c 做语法/类型检查。只声明 windows.c 实际用到的 API 子集，
 * 签名按 Microsoft Learn 文档原型简化（句柄统一 void*，不做链接）。
 * 真 Windows 构建（MSVC/mingw/cosmocc）使用系统自带 windows.h，
 * 本目录绝不进生产构建的 include 路径。 */
#ifndef CCS_WIN32STUB_WINDOWS_H
#define CCS_WIN32STUB_WINDOWS_H

#include <stddef.h>

typedef void *HANDLE;
typedef void *LPVOID;
typedef const void *LPCVOID;
typedef unsigned long DWORD;
typedef unsigned int UINT;
typedef int BOOL;
typedef char CHAR;
typedef unsigned char BYTE;
typedef char *LPSTR;
typedef const char *LPCSTR;

#define TRUE 1
#define FALSE 0
/* 真实 windows.h（windef.h/wingdi.h）的宏污染，桩头必须复刻，
 * 否则本地门禁放行、CI MinGW 才爆（run #20：checks.c 变量 near
 * 被展开成空，expected expression before ')'）。near/far/IN/OUT/
 * OPTIONAL/CONST/VOID/ERROR 是对象式宏，作标识符必炸；min/max
 * 是函数式宏，min(/max( 调用必炸（字段名 .min 安全）。
 * 生产代码不得用这些名字作标识符/函数名。 */
#define near
#define far
#define NEAR
#define FAR
#define IN
#define OUT
#define OPTIONAL
#define CONST const
#define VOID void
#define ERROR 0
#ifndef NOMINMAX
#define min(a, b) (((a) < (b)) ? (a) : (b))
#define max(a, b) (((a) > (b)) ? (a) : (b))
#endif
#define INVALID_HANDLE_VALUE ((HANDLE)(long)-1)
#define INVALID_FILE_ATTRIBUTES ((DWORD)0xFFFFFFFFUL)
#define FILE_ATTRIBUTE_READONLY 0x00000001UL
#define FILE_ATTRIBUTE_DIRECTORY 0x00000010UL
#define HANDLE_FLAG_INHERIT 0x00000001UL
#define STARTF_USESTDHANDLES 0x00000100UL
#define CREATE_NO_WINDOW 0x08000000UL
#define WAIT_OBJECT_0 0UL
#define WAIT_TIMEOUT 258UL
#define STILL_ACTIVE 259UL
#define MAX_PATH 260

typedef struct {
    DWORD nLength;
    LPVOID lpSecurityDescriptor;
    BOOL bInheritHandle;
} SECURITY_ATTRIBUTES;

typedef struct {
    DWORD cb;
    LPSTR lpReserved;
    LPSTR lpDesktop;
    LPSTR lpTitle;
    DWORD dwX;
    DWORD dwY;
    DWORD dwXSize;
    DWORD dwYSize;
    DWORD dwXCountChars;
    DWORD dwYCountChars;
    DWORD dwFillAttribute;
    DWORD dwFlags;
    unsigned short wShowWindow;
    unsigned short cbReserved2;
    BYTE *lpReserved2;
    HANDLE hStdInput;
    HANDLE hStdOutput;
    HANDLE hStdError;
} STARTUPINFOA;

typedef struct {
    HANDLE hProcess;
    HANDLE hThread;
    DWORD dwProcessId;
    DWORD dwThreadId;
} PROCESS_INFORMATION;

typedef struct {
    DWORD dwLowDateTime;
    DWORD dwHighDateTime;
} FILETIME;

typedef struct {
    DWORD dwFileAttributes;
    FILETIME ftCreationTime;
    FILETIME ftLastAccessTime;
    FILETIME ftLastWriteTime;
    DWORD nFileSizeHigh;
    DWORD nFileSizeLow;
    DWORD dwReserved0;
    DWORD dwReserved1;
    CHAR cFileName[MAX_PATH];
    CHAR cAlternateFileName[14];
} WIN32_FIND_DATAA;

BOOL CreatePipe(HANDLE *hReadPipe, HANDLE *hWritePipe,
                SECURITY_ATTRIBUTES *lpPipeAttributes, DWORD nSize);
BOOL SetHandleInformation(HANDLE hObject, DWORD dwMask, DWORD dwFlags);
BOOL CreateProcessA(LPCSTR lpApplicationName, LPSTR lpCommandLine,
                    SECURITY_ATTRIBUTES *lpProcessAttributes,
                    SECURITY_ATTRIBUTES *lpThreadAttributes,
                    BOOL bInheritHandles, DWORD dwCreationFlags,
                    LPVOID lpEnvironment, LPCSTR lpCurrentDirectory,
                    STARTUPINFOA *lpStartupInfo,
                    PROCESS_INFORMATION *lpProcessInformation);
BOOL CloseHandle(HANDLE hObject);
BOOL ReadFile(HANDLE hFile, LPVOID lpBuffer, DWORD nNumberOfBytesToRead,
              DWORD *lpNumberOfBytesRead, LPVOID lpOverlapped);
BOOL WriteFile(HANDLE hFile, LPCVOID lpBuffer, DWORD nNumberOfBytesToWrite,
               DWORD *lpNumberOfBytesWritten, LPVOID lpOverlapped);
BOOL PeekNamedPipe(HANDLE hNamedPipe, LPVOID lpBuffer,
                   DWORD nBufferSize, DWORD *lpBytesRead,
                   DWORD *lpTotalBytesAvail, DWORD *lpBytesLeftThisMessage);
DWORD WaitForSingleObject(HANDLE hHandle, DWORD dwMilliseconds);
BOOL GetExitCodeProcess(HANDLE hProcess, DWORD *lpExitCode);
void Sleep(DWORD dwMilliseconds);
DWORD GetModuleFileNameA(LPVOID hModule, LPSTR lpFilename, DWORD nSize);
DWORD GetFileAttributesA(LPCSTR lpFileName);
BOOL SetFileAttributesA(LPCSTR lpFileName, DWORD dwFileAttributes);
DWORD GetLongPathNameA(LPCSTR lpszShortPath, LPSTR lpszLongPath,
                       DWORD cchBuffer);
UINT GetSystemDirectoryA(LPSTR lpBuffer, UINT uSize);
HANDLE FindFirstFileA(LPCSTR lpFileName, WIN32_FIND_DATAA *lpFindFileData);
BOOL FindNextFileA(HANDLE hFindFile, WIN32_FIND_DATAA *lpFindFileData);
BOOL FindClose(HANDLE hFindFile);
DWORD GetFullPathNameA(LPCSTR lpFileName, DWORD nBufferLength,
                       LPSTR lpBuffer, LPSTR *lpFilePart);

/* ---- D5-P1-6/D5-P1-7 补齐：src/main.c 与 src/engine/windows.c 在 _WIN32
 * 形态下用到的其余 Win32 声明（此前 stub 只覆盖了 vendor 检查所需子集，
 * main.c/windows.c 从未进过 stub 检查表，才漏到 P1-6 这类硬错误）。
 * 声明原型按 Microsoft Learn 简化（句柄统一 void*，不做链接），与
 * deep5 审查员的 scratch stub（~/workspace/deep5-scratch/winstub/，
 * 已实测使 main.c 除 P1-6 外、windows.c 全 clean）同款，只删了其
 * 重复的 SECURITY_NT_AUTHORITY 定义与 NULL 重定义（本文件已含
 * <stddef.h>）。新增的 W 版 API（GetWindowsDirectoryW /
 * GetSystemDirectoryW / WideCharToMultiByte）服务 D5-P1-7。
 * 真 Windows 构建用系统 windows.h，本目录绝不进生产构建 include 路径。 */
typedef unsigned short WORD;
DWORD GetShortPathNameA(LPCSTR lpszLongPath, LPSTR lpszShortPath,
                        DWORD cchBuffer);
typedef struct {
    WORD wProcessorArchitecture;
    WORD wReserved;
    DWORD dwPageSize;
    void *lpMinimumApplicationAddress;
    void *lpMaximumApplicationAddress;
    unsigned long dwActiveProcessorMask;
    DWORD dwNumberOfProcessors;
    DWORD dwProcessorType;
    DWORD dwAllocationGranularity;
    WORD wProcessorLevel;
    WORD wProcessorRevision;
} SYSTEM_INFO;
#define PROCESSOR_ARCHITECTURE_INTEL 0
#define PROCESSOR_ARCHITECTURE_ARM 5
#define PROCESSOR_ARCHITECTURE_AMD64 9
#define PROCESSOR_ARCHITECTURE_ARM64 12
void GetNativeSystemInfo(SYSTEM_INFO *lpSystemInfo);
typedef long LONG;
typedef long long LONGLONG;
typedef unsigned long ULONG;
typedef long LPARAM;
typedef unsigned long WPARAM;
typedef DWORD *LPDWORD;
typedef BYTE *LPBYTE;
typedef WORD *LPWORD;
typedef int INT;
typedef unsigned long long ULONGLONG;
typedef unsigned long long DWORDLONG;
typedef unsigned short WCHAR;
typedef WCHAR *LPWSTR;
typedef const WCHAR *LPCWSTR;
typedef unsigned char UCHAR;
typedef void *HMODULE;
typedef struct { DWORD LowPart; LONG HighPart; } LUID;

#define WINAPI
#define CALLBACK
#define CP_UTF8 65001
#define FILE_ATTRIBUTE_REPARSE_POINT 0x00000400UL
#define FILE_ATTRIBUTE_NORMAL 0x00000080UL
#define FILE_ATTRIBUTE_DEVICE 0x00000040UL
#define FILE_SHARE_READ 0x00000001UL
#define FILE_SHARE_WRITE 0x00000002UL
#define FILE_SHARE_DELETE 0x00000004UL
#define OPEN_EXISTING 3UL
#define OPEN_ALWAYS 4UL
#define CREATE_NEW 1UL
#define FILE_FLAG_BACKUP_SEMANTICS 0x02000000UL
#define FILE_FLAG_OPEN_REPARSE_POINT 0x00200000UL
#define FILE_NAME_NORMALIZED 0x0UL
#define FILE_NAME_OPENED 0x8UL
#define GENERIC_READ 0x80000000UL
#define GENERIC_WRITE 0x40000000UL
#define GENERIC_ALL 0x10000000UL
#define CREATE_SUSPENDED 0x00000004UL
#define CREATE_NEW_CONSOLE 0x00000010UL
#define JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE 0x00002000UL
#define LOAD_LIBRARY_SEARCH_SYSTEM32 0x00000800UL
#define INFINITE 0xFFFFFFFFUL
#define MAXDWORD 0xFFFFFFFFUL
#define MOVEFILE_REPLACE_EXISTING 0x00000001UL
#define MOVEFILE_WRITE_THROUGH 0x00000008UL
#define CTRL_C_EVENT 0UL
#define CTRL_BREAK_EVENT 1UL
#define CTRL_CLOSE_EVENT 2UL
#define CTRL_LOGOFF_EVENT 5UL
#define CTRL_SHUTDOWN_EVENT 6UL
#define TOKEN_QUERY 0x0008UL
#define TokenElevation 20
#define TokenUser 1
#define ERROR_SUCCESS 0UL
/* deep44 A-15 registry read (ProfilesDirectory etc.) */
typedef void *HKEY;
typedef DWORD REGSAM;
#define HKEY_LOCAL_MACHINE ((HKEY)(long)0x80000002L)
#define KEY_QUERY_VALUE 0x0001UL
#define REG_SZ 1UL
#define REG_EXPAND_SZ 2UL
LONG RegOpenKeyExA(HKEY, LPCSTR, DWORD, REGSAM, HKEY *);
LONG RegQueryValueExA(HKEY, LPCSTR, LPDWORD, LPDWORD,
                      LPBYTE, LPDWORD);
LONG RegCloseKey(HKEY);
#define ERROR_FILE_NOT_FOUND 2UL
#define ERROR_PATH_NOT_FOUND 3UL
#define ERROR_INSUFFICIENT_BUFFER 122UL
#define ERROR_ACCESS_DENIED 5UL
#define ERROR_SHARING_VIOLATION 32UL
#define ERROR_LOCK_VIOLATION 33UL
#define SE_FILE_OBJECT 1UL
#define OWNER_SECURITY_INFORMATION 0x00000001UL
#define DACL_SECURITY_INFORMATION 0x00000004UL
#define SECURITY_LOCAL_SYSTEM_RID 18UL
#define SECURITY_WORLD_RID 0UL
#define SECURITY_AUTHENTICATED_USER_RID 11UL
#define SECURITY_BUILTIN_DOMAIN_RID 32UL
#define DOMAIN_ALIAS_RID_USERS 545UL
#define DOMAIN_ALIAS_RID_ADMINS 544UL
#define SECURITY_NT_AUTHORITY {0,0,0,0,0,5}
#define SECURITY_WORLD_SID_AUTHORITY {0,0,0,0,0,1}
#define LOCKFILE_EXCLUSIVE_LOCK 0x00000002UL
#define LOCKFILE_FAIL_IMMEDIATELY 0x00000001UL
#define FILE_WRITE_DATA 0x00000002UL
#define FILE_APPEND_DATA 0x00000004UL
#define FILE_WRITE_EA 0x00000010UL
#define FILE_WRITE_ATTRIBUTES 0x00000100UL
#define FILE_READ_DATA 0x00000001UL
#define FILE_EXECUTE 0x00000020UL
#define DELETE 0x00010000UL
#define WRITE_DAC 0x00040000UL
#define WRITE_OWNER 0x00080000UL
#define TRUSTEE_IS_SID 0
#define TRUSTEE_IS_NAME 1
#define TRUSTEE_IS_USER 1
#define NO_INHERITANCE 0
#define GRANT_ACCESS 1
#define DENY_ACCESS 0
#define SET_ACCESS 2
#define _O_RDWR 0x0002

typedef struct { DWORD LimitFlags; } JOBOBJECT_BASIC_LIMIT_INFORMATION;
typedef struct {
    JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation;
    LONGLONG PerProcessUserTimeLimit;
    LONGLONG PerJobUserTimeLimit;
    DWORD ActiveProcessLimit;
    ULONG Affinity;
    DWORD PriorityClass;
    DWORD SchedulingClass;
} JOBOBJECT_EXTENDED_LIMIT_INFORMATION;
typedef enum { JobObjectBasicLimitInformation=2, JobObjectExtendedLimitInformation=9 } JOBOBJECTINFOCLASS;
typedef struct { BOOL TokenIsElevated; } TOKEN_ELEVATION;
typedef struct { BYTE Sid[68]; } SID_AND_ATTRIBUTES;
typedef struct { SID_AND_ATTRIBUTES User; } TOKEN_USER;
typedef struct {
    DWORD Internal; DWORD InternalHigh;
    union { struct { DWORD Offset; DWORD OffsetHigh; }; void *Pointer; };
    HANDLE hEvent;
} OVERLAPPED;
typedef struct { BYTE Revision; BYTE SubAuthorityCount; BYTE IdentifierAuthority[6]; DWORD SubAuthority[8]; } SID;
typedef SID *PSID;
typedef struct { BYTE Value[6]; } SID_IDENTIFIER_AUTHORITY;
typedef struct {
    DWORD dwFileAttributes; FILETIME ftCreationTime; FILETIME ftLastAccessTime;
    FILETIME ftLastWriteTime; DWORD dwVolumeSerialNumber; DWORD nFileSizeHigh;
    DWORD nFileSizeLow; DWORD nNumberOfLinks; DWORD nFileIndexHigh; DWORD nFileIndexLow;
} BY_HANDLE_FILE_INFORMATION;
typedef void *PACL;
typedef void *PSECURITY_DESCRIPTOR;
typedef DWORD ACCESS_MASK;
typedef struct { void *p; } TRUSTEE_A;

typedef DWORD (WINAPI *LPTHREAD_START_ROUTINE)(LPVOID);
typedef BOOL (WINAPI *PHANDLER_ROUTINE)(DWORD);

DWORD GetLastError(void);
DWORD GetEnvironmentVariableA(LPCSTR lpName, LPSTR lpBuffer, DWORD nSize);
DWORD GetTempPathA(DWORD nBufferLength, LPSTR lpBuffer);
UINT GetWindowsDirectoryA(LPSTR lpBuffer, UINT uSize);
HANDLE CreateFileA(LPCSTR lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode,
                   SECURITY_ATTRIBUTES *lpSecurityAttributes,
                   DWORD dwCreationDisposition, DWORD dwFlagsAndAttributes,
                   HANDLE hTemplateFile);
DWORD GetFinalPathNameByHandleA(HANDLE hFile, LPSTR lpszFilePath,
                                DWORD cchFilePath, DWORD dwFlags);
HANDLE CreateJobObjectA(SECURITY_ATTRIBUTES *lpJobAttributes, LPCSTR lpName);
BOOL SetInformationJobObject(HANDLE hJob, JOBOBJECTINFOCLASS JobObjectInfoClass,
                             LPVOID lpJobObjectInfo, DWORD cbJobObjectInfoLength);
BOOL AssignProcessToJobObject(HANDLE hJob, HANDLE hProcess);
DWORD ResumeThread(HANDLE hThread);
BOOL TerminateProcess(HANDLE hProcess, UINT uExitCode);
ULONGLONG GetTickCount64(void);
HANDLE CreateThread(SECURITY_ATTRIBUTES *lpThreadAttributes, size_t dwStackSize,
                    LPTHREAD_START_ROUTINE lpStartAddress, LPVOID lpParameter,
                    DWORD dwCreationFlags, LPDWORD lpThreadId);
BOOL SetDefaultDllDirectories(DWORD DirectoryFlags);
BOOL SetConsoleCtrlHandler(PHANDLER_ROUTINE HandlerRoutine, BOOL Add);
BOOL OpenProcessToken(HANDLE ProcessHandle, DWORD DesiredAccess, HANDLE *TokenHandle);
HANDLE GetCurrentProcess(void);
DWORD GetCurrentProcessId(void); /* B1（deep8）：selftest_winengine.c 用 */
BOOL GetUserNameA(LPSTR lpBuffer, LPDWORD pcbBuffer); /* B1：util.c 用 */
BOOL LockFileEx(HANDLE hFile, DWORD dwFlags, DWORD dwReserved,
                DWORD nNumberOfBytesToRead, DWORD nNumberOfBytesToWrite,
                OVERLAPPED *lpOverlapped); /* B1：util.c 用 */
/* _fullpath 是 MinGW <stdlib.h> 的 MSVCRT 入口（txn.c 的 win_realpath
 * 用）；桩头的 glibc stdlib.h 没有它，txn.c 已 include <windows.h>，
 * 故在此声明，仅供语法检查。 */
char *_fullpath(char *absPath, const char *relPath, size_t maxLength);
/* _putenv_s 是 MinGW <stdlib.h> 的 MSVCRT 入口（compat.c 的
 * ccs_setenv/ccs_unsetenv 用）；同上，桩头 glibc stdlib.h 没有它，
 * compat.c 已 include <windows.h>，故在此声明，仅供语法检查。 */
int _putenv_s(const char *name, const char *value);
typedef void *HLOCAL;
HLOCAL LocalFree(HLOCAL hMem); /* B1：config.c 用，真实 windows.h 有 */
BOOL GetTokenInformation(HANDLE TokenHandle, int TokenInformationClass,
                         LPVOID TokenInformation, DWORD TokenInformationLength,
                         LPDWORD ReturnLength);
BYTE *GetSidSubAuthorityCount(PSID pSid);
DWORD *GetSidSubAuthority(PSID pSid, DWORD nSubAuthority);
BOOL IsValidSid(PSID pSid);
DWORD GetTempFileNameA(LPCSTR lpPathName, LPCSTR lpPrefixString, UINT uUnique, LPSTR lpTempFileName);
BOOL DeleteFileA(LPCSTR lpFileName);
BOOL MoveFileExA(LPCSTR lpExistingFileName, LPCSTR lpNewFileName, DWORD dwFlags);
BOOL GetComputerNameA(LPSTR lpBuffer, LPDWORD nSize);
DWORD GetCurrentDirectoryA(DWORD nBufferLength, LPSTR lpBuffer);
BOOL SetCurrentDirectoryA(LPCSTR lpPathName);
BOOL GetFileInformationByHandle(HANDLE hFile, BY_HANDLE_FILE_INFORMATION *lpFileInformation);
BOOL AllocateAndInitializeSid(SID_IDENTIFIER_AUTHORITY *pIdentifierAuthority,
                              BYTE nSubAuthorityCount, DWORD dwSubAuthority0,
                              DWORD dwSubAuthority1, DWORD dwSubAuthority2,
                              DWORD dwSubAuthority3, DWORD dwSubAuthority4,
                              DWORD dwSubAuthority5, DWORD dwSubAuthority6,
                              DWORD dwSubAuthority7, PSID *pSid);
void *FreeSid(PSID pSid);
BOOL InitializeSecurityDescriptor(void *pSecurityDescriptor, DWORD dwRevision);
BOOL SetSecurityDescriptorDacl(void *pSecurityDescriptor, BOOL bDaclPresent,
                               void *pDacl, BOOL bDaclDefaulted);
BOOL GetSecurityDescriptorDacl(void *pSecurityDescriptor, BOOL *lpbDaclPresent,
                               void **pDacl, BOOL *lpbDaclDefaulted);
BOOL IsValidSecurityDescriptor(void *pSecurityDescriptor);
DWORD GetLengthSid(PSID pSid);
BOOL EqualSid(PSID pSid1, PSID pSid2);
BOOL CheckTokenMembership(HANDLE TokenHandle, PSID SidToCheck, BOOL *IsMember);
BOOL LookupAccountSidA(LPCSTR lpSystemName, PSID Sid, LPSTR Name, LPDWORD cchName,
                       LPSTR ReferencedDomainName, LPDWORD cchReferencedDomainName,
                       DWORD *peUse);
BOOL GetFileSecurityA(LPCSTR lpFileName, DWORD RequestedInformation,
                      void *pSecurityDescriptor, DWORD nLength, LPDWORD lpnLengthNeeded);
BOOL SetFileSecurityA(LPCSTR lpFileName, DWORD SecurityInformation, void *pSecurityDescriptor);
/* D5-P1-7：系统根目录取自系统配置（W 版 API），不再读进程环境变量。 */
UINT GetWindowsDirectoryW(LPWSTR lpBuffer, UINT uSize);
UINT GetSystemDirectoryW(LPWSTR lpBuffer, UINT uSize);
int WideCharToMultiByte(UINT CodePage, DWORD dwFlags, LPCWSTR lpWideCharStr,
                        int cchWideChar, LPSTR lpMultiByteStr, int cbMultiByte,
                        LPCSTR lpDefaultChar, BOOL *lpUsedDefaultChar);

#endif /* CCS_WIN32STUB_WINDOWS_H */
