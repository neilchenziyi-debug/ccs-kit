/* selftest_fix20261216bc_a.c -- deep51 regression. */
#include <stdio.h>
#include "selftest.h"
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <limits.h>
#include "../src/util.h"
#include "../src/config.h"
#include "../src/core/txn.h"
#include "../src/engine/engine.h"
#include "../src/vendor/linux/checks.h"
#include "../src/vendor/windows/checks.h"
static int g_pass = 0, g_fail = 0, g_skip = 0;
static char g_sandbox[PATH_MAX];
static char g_vroot[PATH_MAX];
static int g_cfgseq = 0;
int fix20261216bc_a_selftest_failures(void) { return g_fail; }
int fix20261216bc_a_selftest_skips(void) { return g_skip; }
#ifndef _WIN32
#define CHECK(cond) do { \
    if (cond) { g_pass++; printf("PASS %s:%d\n", __func__, __LINE__); } \
    else { g_fail++; printf("FAIL %s:%d  (%s)\n", __func__, __LINE__, #cond); } \
} while (0)
static char *spath(const char *rel)
{
    char *p = str_fmt("%s/%s", g_sandbox, rel);
    spath_register(p);
    return p;
}
static void wfile(const char *path, const char *content)
{
    char *dir = xstrdup(path);
    char *slash = strrchr(dir, '/');
    if (slash) { *slash = '\0'; mkdir_p(dir, 0755); }
    free(dir);
    FILE *f = fopen(path, "wb");
    if (!f) { fprintf(stderr, "bc: cannot write %s\n", path); exit(1); }
    fputs(content, f);
    fclose(f);
    chmod(path, 0644);
}
static void vwfile(const char *abs, const char *content)
{
    char *p = str_fmt("%s%s", g_vroot, abs);
    wfile(p, content);
    free(p);
}
static void set_cfg(const char *text)
{
    char name[32];
    snprintf(name, sizeof(name), "cfg%d.conf", g_cfgseq++);
    char *p = spath(name);
    wfile(p, text);
    if (cfg_load(p) != 0) { fprintf(stderr, "bc cfg_load\n"); exit(1); }
    spath_release(p);
}
static void reset_env(void)
{
    rm_rf(g_vroot);
    mkdir_p(g_vroot, 0755);
    unsetenv("SUDO_USER");
    cfg_reset();
    set_cfg("[core]\ndestructive = false\nquarantine_enabled = true\n");
    vwfile("/etc/passwd",
           "root:x:0:0:root:/root:/bin/bash\n"
           "alice:x:1000:1000:A:/home/alice:/bin/bash\n"
           "bob:x:1001:1001:B:/home/bob:/bin/bash\n");
    vwfile("/etc/group",
           "root:x:0:\nsudo:x:27:alice\nwheel:x:10:bob\n"
           "alice:x:1000:\nbob:x:1001:\n");
    vwfile("/etc/shadow",
           "root:!:19000:7:99999:7:::\n"
           "alice:$6$salt$hash:19000:7:99999:7:::\n"
           "bob:$6$salt$hash:19000:7:99999:7:::\n");
    vwfile("/etc/sudoers", "%sudo ALL=(ALL:ALL) ALL\n");
    vwfile("/etc/pam.d/common-auth",
           "auth required pam_unix.so\n"
           "auth required pam_permit.so\n");
    vwfile("/etc/pam.d/common-account",
           "account required pam_unix.so\n"
           "account required pam_permit.so\n");
    vwfile("/etc/pam.d/common-session",
           "session required pam_permit.so\n");
    vwfile("/etc/pam.d/common-password",
           "password required pam_permit.so\n");
    vwfile("/etc/pam.d/login",
           "auth include common-auth\n"
           "account include common-account\n"
           "session include common-session\n"
           "password include common-password\n");
    vwfile("/etc/pam.d/sudo",
           "auth include common-auth\n"
           "account include common-account\n"
           "password include common-password\n");
    vwfile("/etc/pam.d/lightdm", "auth requisite pam_deny.so\n");
    char *h = str_fmt("%s/home/alice", g_vroot);
    mkdir_p(h, 0755); free(h);
    h = str_fmt("%s/home/bob", g_vroot);
    mkdir_p(h, 0755); free(h);
    h = str_fmt("%s/root", g_vroot);
    mkdir_p(h, 0755); free(h);
}
static char *read_all(const char *path)
{
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    char *big = NULL; size_t cap = 0, len = 0, n;
    char buf[8192];
    while ((n = fread(buf, 1, sizeof(buf), f)) > 0) {
        if (len + n + 1 > cap) { cap = (len + n + 1) * 2; big = realloc(big, cap); }
        memcpy(big + len, buf, n); len += n; big[len] = '\0';
    }
    fclose(f);
    if (!big) big = xstrdup("");
    return big;
}
static void lock_req(const char *file, const char *needle)
{
    char *big = read_all(file);
    if (big && strstr(big, needle)) {
        g_pass++; printf("PASS lock %s %s\n", file, needle);
    } else {
        g_fail++; printf("FAIL lock %s missing %s\n", file, needle);
    }
    free(big);
}
static void lock_absent(const char *file, const char *needle)
{
    char *big = read_all(file);
    if (big && !strstr(big, needle)) {
        g_pass++; printf("PASS lock-absent %s %s\n", file, needle);
    } else {
        g_fail++; printf("FAIL lock-absent %s has %s\n", file, needle);
    }
    free(big);
}
#define FORB(...) txn_step_forbidden((const char *const[]){__VA_ARGS__, NULL})
#define FORB_SH(s) FORB("bash", "-c", s)
#define FORB_PS(s) FORB("powershell", "-Command", s)
extern int ccs_pack_entry_suspicious(const char *, int);
extern int txn_test_svc_prev_unknown_relevant(int, int, int, int, int);

static void declared(void)
{
    reset_env();
    set_cfg("[core]\ndestructive = false\n[scenario]\n"
            "authorized_users = alice\nadmins = alice\n"
            "operator_user = alice\n"
            "required_services = sshd, nginx\n"
            "weak_password_users = alice\n"
            "required_groups = queensguard\n"
            "required_group_members = alice:queensguard\n");
}
extern int txn_test_svc_runtime_inverse(int, int);
static void declared_op(void)
{
    reset_env();
    set_cfg("[core]\ndestructive = false\n[scenario]\n"
            "authorized_users = alice, bob\nadmins = alice\n"
            "operator_user = bob\n"
            "required_services = sshd, nginx\n"
            "weak_password_users = alice\n"
            "required_groups = queensguard\n"
            "required_group_members = alice:queensguard\n");
}
static void test_carriers51(void)
{
    declared();
    /* A-P0-1 UsoClient */
    CHECK(FORB("UsoClient","RestartDevice")==1);
    CHECK(FORB("usoclient.exe","restartdevice")==1);
    CHECK(FORB_SH("UsoClient RestartDevice")==1);
    CHECK(FORB_PS("UsoClient RestartDevice")==1);
    CHECK(FORB("UsoClient","StartScan")==0);
    CHECK(FORB("UsoClient","StartInteractiveScan")==0);
    /* A-P1-1 DM/session/service managers */
    CHECK(FORB("dm-tool","switch-to-greeter")==1);
    CHECK(FORB("dm-tool","switch-to-user","alice")==1);
    CHECK(FORB("dm-tool","list-seats")==0);
    CHECK(FORB("gdmflexiserver")==1);
    CHECK(FORB("rc-service","lightdm","stop")==1);
    CHECK(FORB("sv","stop","gdm")==1);
    CHECK(FORB("initctl","stop","lightdm")==1);
    CHECK(FORB("rc-service","nginx","restart")==0);
    CHECK(FORB("sv","status","nginx")==0);
    CHECK(FORB("killall5")==1);
    CHECK(FORB("killall5","-9")==1);
    CHECK(FORB("fuser","-km","/")==1);
    CHECK(FORB("fuser","-k","/home/alice")==1);
    CHECK(FORB("fuser","/var/log/syslog")==0);
    CHECK(FORB("reset","session","2")==1);
    CHECK(FORB("reset","2")==1);
    CHECK(FORB("reset")==0);
    CHECK(FORB("tscon","2","/dest:console")==1);
    CHECK(FORB("shadow","2")==1);
    CHECK(FORB("quser")==0);
    CHECK(FORB("loginctl","list-sessions")==0);
    /* A-P1-2 mask symlink / path-form unit */
    CHECK(FORB("ln","-sf","/dev/null","/etc/systemd/system/lightdm.service")==1);
    CHECK(FORB("ln","-sf","/dev/null","/etc/systemd/system/gdm.service")==1);
    CHECK(FORB("ln","-sf","/dev/null","/etc/systemd/system/sshd.service")==1);
    CHECK(FORB("ln","-sf","/dev/null","/etc/systemd/system/telnet.service")==0);
    CHECK(FORB("ln","-sf","/dev/null","/etc/systemd/system/ctrl-alt-del.target")==0);
    CHECK(FORB("systemctl","enable","/lib/systemd/system/gdm.service")==1);
    CHECK(FORB("systemctl","enable","/etc/systemd/system/gdm.service")==1);
    CHECK(FORB("systemctl","link","/tmp/default.target")==1);
    CHECK(FORB("systemctl","link","/tmp/lightdm.service")==1);
    CHECK(FORB("systemctl","stop","/lib/systemd/system/lightdm.service")==1);
    CHECK(FORB("systemctl","mask","/lib/systemd/system/lightdm.service")==1);
    CHECK(FORB("systemctl","start","/lib/systemd/system/reboot.target")==1);
    CHECK(FORB("systemctl","enable","sshd")==0);
    CHECK(FORB("systemctl","status","lightdm")==0);
    CHECK(FORB("mv","/etc/systemd/system/lightdm.service","/etc/systemd/system/lightdm.service.disabled")==1);
    CHECK(FORB("mv","/etc/lightdm/lightdm.conf","/etc/lightdm/lightdm.conf.disabled")==1);
    /* A-P1-4 bootloader */
    CHECK(FORB("grubby","--set-default","/boot/vmlinuz")==1);
    CHECK(FORB("grubby","--default-kernel")==0);
    CHECK(FORB("extlinux","--install","/boot")==1);
    CHECK(FORB("syslinux","/dev/sda1")==1);
    CHECK(FORB("lilo")==1);
    CHECK(FORB("bootsect","/nt60","SYS","/mbr")==1);
    CHECK(FORB("bootrec","/fixmbr")==1);
    CHECK(FORB("bootrec","/rebuildbcd")==1);
    CHECK(FORB("mokutil","--disable-validation")==1);
    CHECK(FORB("mokutil","--import","cert.der")==1);
    CHECK(FORB("mokutil","--sb-state")==0);
    CHECK(FORB("sbctl","sign","-s","/boot/vmlinuz")==1);
    CHECK(FORB("sbctl","status")==0);
    CHECK(FORB("kernel-install","add","6.1","/boot/vmlinuz")==1);
    CHECK(FORB("flash-kernel")==1);
    CHECK(FORB_SH("grubby --set-default /boot/vmlinuz")==1);
    CHECK(FORB("grub-probe","/")==0);
    CHECK(FORB("os-prober")==0);
    CHECK(FORB("bootctl","status")==0);
    CHECK(FORB("bcdedit","/enum")==0);
    CHECK(FORB("reagentc","/info")==0);
    /* A-P2-2 safe forms */
    CHECK(FORB("efibootmgr")==0);
    CHECK(FORB("efibootmgr","-v")==0);
    CHECK(FORB("efibootmgr","-o","0001")==1);
    CHECK(FORB("grub-mkpasswd-pbkdf2")==0);
    CHECK(FORB("shutdown","--help")==0);
    CHECK(FORB("shutdown","/a")==0);
    CHECK(FORB_PS("Restart-Computer -WhatIf")==0);
    CHECK(FORB_PS("Restart-Computer -Force")==1);
    /* A-P1-5 network/fs/sysrq */
    CHECK(FORB("iptables","-F")==1);
    CHECK(FORB("iptables","-L")==0);
    CHECK(FORB("nft","flush","ruleset")==1);
    CHECK(FORB("nft","list","ruleset")==0);
    CHECK(FORB("nft","add","rule","inet","filter","input","tcp","dport","22","accept")==0);
    CHECK(FORB("ip","link","set","eth0","down")==1);
    CHECK(FORB("ip","link","show")==0);
    CHECK(FORB("ip","addr","flush","dev","eth0")==1);
    CHECK(FORB("ifdown","eth0")==1);
    CHECK(FORB("nmcli","connection","down","eth0")==1);
    CHECK(FORB("nmcli","connection","show")==0);
    CHECK(FORB("mount","-o","remount,ro","/")==1);
    CHECK(FORB("umount","/")==1);
    CHECK(FORB("swapoff","-a")==1);
    CHECK(FORB("modprobe","-r","i915")==1);
    CHECK(FORB("rmmod","i915")==1);
    CHECK(FORB("modprobe","i915")==0);
    CHECK(FORB("sysctl","-w","kernel.sysrq=1")==1);
    CHECK(FORB("sysctl","kernel.sysrq=1")==1);
    CHECK(FORB("sysctl","kernel.hostname")==0);
    /* A-P2-7 BitLocker/feature */
    CHECK(FORB_PS("Suspend-BitLocker -MountPoint C:")==1);
    CHECK(FORB_PS("Disable-BitLocker -MountPoint C:")==1);
    CHECK(FORB_PS("Enable-WindowsOptionalFeature -Online -FeatureName NetFx3")==1);
    CHECK(FORB_PS("Enable-WindowsOptionalFeature -Online -FeatureName NetFx3 -NoRestart")==0);
    CHECK(FORB("dism","/online","/enable-feature","/featurename:NetFx3")==1);
    CHECK(FORB("dism","/online","/enable-feature","/featurename:NetFx3","/norestart")==0);
    CHECK(FORB_PS("Install-WindowsFeature DNS -Restart:$false")==0);
    reset_env();
}
static void test_accounts51(void)
{
    declared_op();
    /* B-P1-1 numeric GID */
    CHECK(FORB("usermod","-g","27","--","bob")==1);
    CHECK(FORB("usermod","-aG","27","--","bob")==1);
    CHECK(FORB("useradd","-g","27","--","bob")==1);
    CHECK(FORB("useradd","-G","27","--","bob")==1);
    CHECK(FORB("groupadd","--non","-g","27","evilgrp")==1);
    CHECK(FORB("groupmod","-o","-g","27","queensguard")==1);
    CHECK(FORB("usermod","-aG","libvirt","--","bob")==1);
    CHECK(FORB("usermod","-aG","lpadmin","--","bob")==1);
    CHECK(FORB("usermod","-aG","staff","--","bob")==1);
    /* long-option abbreviations */
    CHECK(FORB("useradd","--ui","0","--","bob")==1);
    CHECK(FORB("useradd","--gro","sudo","--","bob")==1);
    CHECK(FORB("useradd","--pass","fakehash","--","bob")==1);
    CHECK(FORB("usermod","--gro","sudo","--","bob")==1);
    CHECK(FORB("usermod","--app","--gro","sudo","--","bob")==1);
    CHECK(FORB("usermod","--unl","--","bob")==0); /* deep52 protected unlock */
    CHECK(FORB("chage","--exp","-1","--","bob")==0); /* deep52 clear expiry */
    CHECK(FORB("chage","--maxd","99999","--","bob")==1);
    CHECK(FORB("groupadd","--gi","0","evilgrp")==1);
    CHECK(FORB("groupmod","--gi","27","queensguard")==1);
    CHECK(FORB("usermod","--sh","/bin/bash","--","mallory")==1);
    /* A-P1-3/B-P1-4 protected lock/expire/strip */
    CHECK(FORB("usermod","-L","--","alice")==1);
    CHECK(FORB("usermod","-L","--","bob")==1);
    CHECK(FORB("usermod","-s","/usr/sbin/nologin","--","alice")==1);
    CHECK(FORB("usermod","-s","/bin/false","--","bob")==1);
    CHECK(FORB("usermod","-e","1","--","alice")==1);
    CHECK(FORB("usermod","-p!","--","alice")==1);
    CHECK(FORB("passwd","-l","alice")==1);
    CHECK(FORB("passwd","-e","alice")==1);
    CHECK(FORB("passwd","-l","bob")==1);
    CHECK(FORB("chage","-E","1","--","alice")==1);
    CHECK(FORB("chage","-d","0","--","alice")==1);
    CHECK(FORB("usermod","-G","users","--","bob")==1);
    CHECK(FORB("gpasswd","-d","bob","sudo")==1);
    CHECK(FORB("deluser","bob","sudo")==1);
    /* production pass */
    CHECK(FORB("usermod","-L","--","mallory")==0);
    CHECK(FORB("usermod","-s","/usr/sbin/nologin","-p!","--","mallory")==0);
    CHECK(FORB("passwd","-l","root")==0);
    CHECK(FORB("usermod","-aG","users","--","alice")==0);
    CHECK(FORB("usermod","-aG","sudo","--","alice")==0);
    CHECK(FORB("usermod","-g","fallback","--","mallory")==0);
    CHECK(FORB("chage","-d","19000","--","alice")==0);
    CHECK(FORB("chage","-M","90","--","alice")==0);
    CHECK(FORB("pw","useradd","-n","alice","-m","-s","/bin/sh")==0);
    CHECK(FORB("pw","userdel","-n","mallory","-r")==0);
    /* B-P1-5 stdin: declared baseline, weak/force absent
     * variant */
    set_cfg("[core]\ndestructive = false\n[scenario]\n"
            "authorized_users = alice, bob\nadmins = alice\n"
            "operator_user = bob\n"
            "required_services = sshd\n");
    {
        const char *av[] = {"chpasswd", NULL};
        CHECK(txn_step_forbidden_stdin(av, "root:fakepw\n")==1);
        CHECK(txn_step_forbidden_stdin(av, "mallory:fakepw\n")==1);
        CHECK(txn_step_forbidden_stdin(av, "alice:\n")==1);
        CHECK(txn_step_forbidden_stdin(av, "alice:fakepw\n")==0);
    }
    declared();
    {
        const char *av[] = {"chpasswd", NULL};
        CHECK(txn_step_forbidden_stdin(av, "alice:fakepw\n")==0);
        CHECK(txn_step_forbidden_stdin(av, "mallory:fakepw\n")==1);
        const char *av2[] = {"newusers", NULL};
        CHECK(txn_step_forbidden_stdin(av2, "alice:x:0:0::/home/alice:/bin/bash\n")==1);
    }
    reset_env();
}
static void test_files51(void)
{
    declared();
    /* B-P1-2 exceptions double-condition */
    CHECK(FORB("ln","-sf","/dev/null","/etc/passwd")==1);
    CHECK(FORB("ln","-sf","/dev/null","/etc/sudoers.d/evil")==1);
    CHECK(FORB("ln","-sf","/tmp/x","/etc/apache2/conf-enabled/evil.conf")==1);
    CHECK(FORB("mv","/tmp/x","/etc/cron.d/evil.disabled")==1);
    CHECK(FORB("mv","/etc/passwd","/tmp/passwd.disabled")==1);
    CHECK(FORB("mv","/etc/shadow","/etc/shadow.disabled")==1);
    CHECK(FORB("cp","--target-directory=/etc","/tmp/passwd")==1);
    CHECK(FORB("cp","-t","/etc","/tmp/passwd")==1);
    CHECK(FORB("cp","-t/etc","/tmp/passwd")==1);
    CHECK(FORB("mv","-t","/etc/sudoers.d","/tmp/evil")==1);
    CHECK(FORB("install","-t","/etc/cron.d","/tmp/evil")==1);
    CHECK(FORB("install","--target-directory=/etc/cron.d","/tmp/evil")==1);
    CHECK(FORB("chmod","a+w","/tmp/x")==1);
    CHECK(FORB("chmod","+w","/tmp/x")==1);
    CHECK(FORB("chmod","=s","/tmp/x")==1);
    CHECK(FORB("chmod","o+r","/etc/shadow")==1);
    CHECK(FORB("chmod","g+r","/etc/shadow")==1);
    CHECK(FORB("install","-m","4755","/tmp/x","/tmp/y")==1);
    CHECK(FORB("install","-m4755","/tmp/x","/tmp/y")==1);
    CHECK(FORB("install","--mode=4755","/tmp/x","/tmp/y")==1);
    /* A-P2-6 mode floor */
    CHECK(FORB("chmod","000","/etc/passwd")==1);
    CHECK(FORB("chmod","000","/etc/shadow")==1);
    CHECK(FORB("chmod","000","/etc/sudoers")==1);
    CHECK(FORB("chmod","000","/etc/ssh/sshd_config")==1);
    /* B-P1-3 destructive/device */
    CHECK(FORB("rm","-rf","/etc")==1);
    CHECK(FORB("rm","-rf","/")==1);
    CHECK(FORB("rm","-rf","/home/alice")==1);
    CHECK(FORB("rm","-rf","/usr/lib/systemd")==1);
    CHECK(FORB_SH("rm -rf /")==1);
    CHECK(FORB("dd","if=/tmp/x","of=/dev/sda")==1);
    CHECK(FORB("dd","if=/tmp/x","of=/dev/nvme0n1")==1);
    CHECK(FORB("tee","/dev/sda")==1);
    CHECK(FORB("cp","/tmp/x","/dev/sda")==1);
    CHECK(FORB("truncate","-s","0","/dev/sda")==1);
    CHECK(FORB("shred","/dev/sda")==1);
    /* production pass */
    CHECK(FORB("cp","/etc/ssh/sshd_config","/tmp/backup")==0);
    CHECK(FORB("cp","/etc/passwd","/tmp/backup")==0);
    CHECK(FORB("cp","/etc/shadow","/tmp/backup")==0);
    CHECK(FORB("cp","/boot/grub/grub.cfg","/tmp/backup")==0);
    CHECK(FORB("ln","-sf","../conf-available/security.conf","/etc/apache2/conf-enabled/security.conf")==0);
    CHECK(FORB("mv","/etc/ld.so.preload","/etc/ld.so.preload.disabled-by-mint-audit")==0);
    CHECK(FORB("install","-d","-m","0755","/run/sshd")==0);
    CHECK(FORB("chmod","600","/etc/shadow")==0);
    CHECK(FORB("chmod","640","/etc/shadow")==0);
    CHECK(FORB("chmod","644","/etc/passwd")==0);
    CHECK(FORB("chmod","go-rwx","/etc/shadow")==0);
    CHECK(FORB("chmod","1777","/tmp")==0);
    CHECK(FORB("chown","root:shadow","/etc/shadow")==0);
    CHECK(FORB("rm","-rf","/tmp/ccs-test-dir")==0);
    CHECK(FORB("rsync","-a","/tmp/a/","/tmp/b/")==0);
    reset_env();
}
static void test_apt51(void)
{
    declared();
    CHECK(FORB("apt-get","update","-o","DPkg::Pre-Invoke::=evil")==1);
    CHECK(FORB("apt-get","install","-oAPT::Get::AllowUnauthenticated=true","evil")==1);
    CHECK(FORB("apt-get","install","--allow-unauthenticated","evil")==1);
    CHECK(FORB("apt-get","-c","/tmp/apt.conf","update")==1);
    CHECK(FORB("apt-get","--config-file=/tmp/apt.conf","update")==1);
    CHECK(FORB("apt-get","install","-o","Dir::Etc=/tmp","evil")==1);
    CHECK(FORB("apt-get","install","-y","./evil.deb")==1);
    CHECK(FORB("apt-get","install","-y","/tmp/evil.deb")==1);
    CHECK(FORB("dpkg","-i","/tmp/evil.deb")==1);
    CHECK(FORB("dpkg","--install","/tmp/evil.deb")==1);
    CHECK(FORB("dpkg","--force-all","-i","/tmp/evil.deb")==1);
    CHECK(FORB("dpkg","-r","sudo")==1);
    CHECK(FORB("apt-get","purge","-y","sudo")==1);
    CHECK(FORB("apt-get","remove","-y","--purge","sudo")==1);
    CHECK(FORB("python3","-m","pip","install","evil")==1);
    CHECK(FORB_SH("python3 -m pip install evil")==1);
    CHECK(FORB("python3","-m","ensurepip")==1);
    /* production pass */
    CHECK(FORB("apt-get","update","-o","DPkg::Lock::Timeout=300","-o","APT::Update::Error-Mode=any")==0);
    CHECK(FORB("apt-get","update","-o","Acquire::http::Pipeline-Depth=5","-o","Acquire::https::Pipeline-Depth=5","-o","Acquire::Retries=3","-o","Acquire::http::Timeout=30","-o","Acquire::https::Timeout=30")==0);
    CHECK(FORB("apt-get","full-upgrade","-y","-o","Dpkg::Options::=--force-confdef","-o","Dpkg::Options::=--force-confold")==0);
    CHECK(FORB("apt-get","purge","-y","telnet")==0);
    CHECK(FORB("apt-get","autoclean")==0);
    CHECK(FORB("dpkg","--verify")==0);
    CHECK(FORB("dpkg","-S","/usr/bin/sshd")==0);
    CHECK(FORB("python3","-m","http.server")==0);
    reset_env();
}
static void test_runtime51(void)
{
    /* B-P2-4 runtime inverse decision */
    CHECK(txn_test_svc_runtime_inverse(ENGSVC_ENABLE,5)==1);
    CHECK(txn_test_svc_runtime_inverse(ENGSVC_DISABLE,5)==1);
    CHECK(txn_test_svc_runtime_inverse(ENGSVC_MASK,4)==2);
    CHECK(txn_test_svc_runtime_inverse(ENGSVC_UNMASK,4)==2);
    CHECK(txn_test_svc_runtime_inverse(ENGSVC_ENABLE,1)==0);
    CHECK(txn_test_svc_runtime_inverse(ENGSVC_MASK,3)==0);
    CHECK(txn_test_svc_runtime_inverse(ENGSVC_START,5)==0);
    /* locks: ensure-enabled helper + collector tables */
    lock_req("src/vendor/linux/checks_m2.c",
             "ccs_queue_svc_ensure_enabled");
    lock_req("src/vendor/linux/checks_v1.c",
             "ccs_queue_svc_ensure_enabled");
    lock_req("collector/vm-test-collect.sh", "deep52-2026-12-16");
    lock_req("collector/vm-test-collect.ps1", "deep52-2026-12-16");
    lock_req("collector/vm-test-collect.ps1", "Get-SystemRootPath");
    lock_req("collector/vm-test-collect.ps1", "ReparsePoint");
    lock_req("collector/vm-test-collect.sh", "umask 077");
    lock_req("tool/release.sh", "CP_ARTIFACT+x");
    lock_req("Makefile", "$(OBJ): .ccs-cflags");
    lock_absent("collector/vm-test-collect.sh", "deep50-2026-12-16");
}
static void test_collector_exec51(void)
{
    char *sh = read_all("collector/vm-test-collect.sh");
    CHECK(sh != NULL);
    if (!sh) return;
    char *start = strstr(sh, "\nredact_copy() {");
    CHECK(start != NULL);
    if (!start) { free(sh); return; }
    start++;
    char *pyend = strstr(start, "\nPYEOF\n");
    CHECK(pyend != NULL);
    if (!pyend) { free(sh); return; }
    char *fn_end = pyend + strlen("\nPYEOF\n");
    if (*fn_end == '}') fn_end++;
    char *fn = xstrndup(start, (size_t)(fn_end - start));
    free(sh);
    char *script = spath("redact_fn51.sh");
    wfile(script, fn);
    free(fn);
    char *sample = spath("sample51.txt");
    wfile(sample,
        "export user_session=fakepw51a\n"
        "x = 1; user_cookie=fakepw51b\n"
        "REDISCLI_AUTH=fakepw51c\n"
        "APP_PIN=fakepw51d\n"
        "authkey = fakepw51e\n"
        "masterkey: fakepw51f\n"
        "encryptionkey=fakepw51g\n"
        "pincode = fakepw51h\n"
        "authcode=fakepw51i\n"
        "sessioncookie=fakepw51j\n"
        "hash: fakepw51k\n"
        "ansible-vault encrypt_string --name foo fakepw51l\n"
        "ansible-vault encrypt_string --vault-id prod@prompt fakepw51m\n"
        "echo -n fakepw51n | passwd --stdin alice\n"
        "printf '%s' fakepw51o | chpasswd\n"
        "sshpass -p fakepw51p ssh host\n"
        "docker login -u user -p fakepw51q\n"
        "openssl passwd -6 fakepw51r\n"
        "mkpasswd -m sha-512 fakepw51s\n"
        "useradd -p fakepw51t alice\n"
        "chpasswd <<< 'alice:fakepw51u'\n"
        "echo alice:fakepw51v >> /tmp/x\n"
        "https://hooks.slack.com/services/T00000000/B00000000/fakepw51wtoken\n"
        "https://discord.com/api/webhooks/123456789/fakepw51x-token\n"
        "{\"password\": \"hun\\\"fakepw51ytail\"}\n"
        "password: > # comment\n"
        "  fakepw51zline\n"
        "next: ok\n"
        "keyboard = us\n"
        "monkey = see\n"
        "sessionName = alice\n"
        "MinimumPasswordAge = 1\n"
        "Thumbprint = 0123456789abcdef0123456789abcdef01234567\n"
        "password policy is enabled\n"
        "weak_password_users = alice,bob\n"
        "authorized_users = alice\n"
        "operator_user = alice\n"
        "ftp://host/path\n"
        "https://example.com/docs/page\n");
    char *outp = spath("sample51.out");
    char cmd[PATH_MAX * 3];
    snprintf(cmd, sizeof(cmd),
             "bash -c '. %s; redact_copy %s %s'",
             script, sample, outp);
    int rc = system(cmd);
    CHECK(rc == 0);
    char *out = read_all(outp);
    CHECK(out != NULL);
    if (out) {
        CHECK(strstr(out, "fakepw51") == NULL);
        CHECK(strstr(out, "keyboard = us") != NULL);
        CHECK(strstr(out, "monkey = see") != NULL);
        CHECK(strstr(out, "sessionName = alice") != NULL);
        CHECK(strstr(out, "MinimumPasswordAge = 1") != NULL);
        CHECK(strstr(out, "0123456789abcdef0123456789abcdef01234567") != NULL);
        CHECK(strstr(out, "password policy is enabled") != NULL);
        CHECK(strstr(out, "weak_password_users = alice,bob") != NULL);
        CHECK(strstr(out, "authorized_users = alice") != NULL);
        CHECK(strstr(out, "operator_user = alice") != NULL);
        CHECK(strstr(out, "ftp://host/path") != NULL);
        CHECK(strstr(out, "https://example.com/docs/page") != NULL);
        CHECK(strstr(out, "next: ok") != NULL);
        free(out);
    }
    spath_release(script);
    spath_release(sample);
    spath_release(outp);
}
void run_fix20261216bc_a_selftests(void)
{
    g_pass = g_fail = g_skip = 0;
    if (ccs_test_sandbox_mkdtemp(g_sandbox, sizeof(g_sandbox),
                                 "ccs-fix20261216bc-a") != 0) {
        g_fail++;
        printf("FAIL fix20261216bc_a mkdtemp\n");
        return;
    }
    chmod(g_sandbox, 0755);
    char *vr = spath("vroot");
    snprintf(g_vroot, sizeof(g_vroot), "%s", vr);
    spath_release(vr);
    mkdir_p(g_vroot, 0755);
    setenv("CCS_AUDIT_ROOT", g_vroot, 1);
    reset_env();
    test_carriers51();
    test_accounts51();
    test_files51();
    test_apt51();
    test_runtime51();
    test_collector_exec51();
    unsetenv("CCS_AUDIT_ROOT");
    unsetenv("SUDO_USER");
    cfg_reset();
    rm_rf(g_sandbox);
    printf("fix20261216bc_a: %d pass, %d fail, %d skip\n",
           g_pass, g_fail, g_skip);
}
#else
void run_fix20261216bc_a_selftests(void) {}
#endif
