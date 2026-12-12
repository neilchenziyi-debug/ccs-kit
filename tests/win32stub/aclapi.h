/* aclapi.h — 最小 Win32 桩头（仅供本机语法检查，非 Windows 构建使用）。
 *
 * 用途：Linux 本机无 aclapi.h 时，以
 *   gcc -fsyntax-only -D_WIN32 -DCCS_WIN32STUB -Itests/win32stub ...
 * 对 _WIN32 形态的源文件做语法/类型检查。只声明本仓库 _WIN32 代码
 * 实际用到的入口子集（GetSecurityInfo / GetEffectiveRightsFromAclA /
 * BuildTrusteeWithSidA：config.c 的句柄级特权信任判定），签名按
 * Microsoft Learn 文档原型简化（对象类型与安全信息参数取 DWORD，
 * 因桩头 windows.h 已以宏定义 SE_FILE_OBJECT 等常量；句柄与
 * SID/ACL/安全描述符类型复用桩头 windows.h 的定义），不做链接。
 * 真 Windows 构建（MSVC/mingw）使用系统自带 aclapi.h，本目录绝不
 * 进生产构建的 include 路径。 */
#ifndef CCS_WIN32STUB_ACLAPI_H
#define CCS_WIN32STUB_ACLAPI_H

#include <windows.h>

DWORD GetSecurityInfo(HANDLE handle, DWORD ObjectType, DWORD SecurityInfo,
                      PSID *ppsidOwner, PSID *ppsidGroup, PACL *ppDacl,
                      PACL *ppSacl, PSECURITY_DESCRIPTOR *ppSecurityDescriptor);
DWORD GetEffectiveRightsFromAclA(PACL pacl, TRUSTEE_A *pTrustee,
                                 ACCESS_MASK *pAccessRights);
void BuildTrusteeWithSidA(TRUSTEE_A *pTrustee, PSID pSid);

#endif /* CCS_WIN32STUB_ACLAPI_H */
