// Minimal KSU/KPM userspace probe (independent of ksud version).
// Verifies whether the running KernelSU module actually has KPM support.
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <dirent.h>

#define MAGIC1 0xDEADBEEF
#define MAGIC2 0xCAFEBABE
#define KSU_IOCTL_GET_INFO _IOR('K', 2, struct ksu_get_info_cmd)
#define KSU_IOCTL_GET_FULL_VERSION _IOC(_IOC_READ, 'K', 100, 0)
#define KSU_IOCTL_KPM _IOC(_IOC_READ | _IOC_WRITE, 'K', 200, 0)

struct ksu_get_info_cmd {
    uint32_t version, flags, features, uapi_version;
};
struct ksu_kpm_cmd {
    uint64_t control_code, arg1, arg2, result_code;
};

static int get_ksu_fd(void) {
    // Prefer the current process's inherited driver fd when present.
    DIR *d = opendir("/proc/self/fd");
    if (d) {
        struct dirent *e;
        while ((e = readdir(d))) {
            if (e->d_name[0] == '.') continue;
            char p[64], target[256];
            snprintf(p, sizeof(p), "/proc/self/fd/%s", e->d_name);
            ssize_t n = readlink(p, target, sizeof(target) - 1);
            if (n > 0) {
                target[n] = '\0';
                if (strstr(target, "[ksu_driver]")) {
                    closedir(d);
                    return atoi(e->d_name);
                }
            }
        }
        closedir(d);
    }
    int fd = -1;
    syscall(SYS_reboot, MAGIC1, MAGIC2, 0, &fd);
    return fd;
}

static void kpm_call(int fd, uint64_t code, void *buf, uint64_t len, const char *name) {
    int64_t ret = -1;
    struct ksu_kpm_cmd cmd = {
        .control_code = code,
        .arg1 = (uint64_t)buf,
        .arg2 = len,
        .result_code = (uint64_t)&ret,
    };
    errno = 0;
    int rc = ioctl(fd, KSU_IOCTL_KPM, &cmd);
    printf("%s: ioctl rc=%d errno=%d (%s), result=%lld\n",
           name, rc, errno, strerror(errno), (long long)ret);
}

int main(int argc, char **argv) {
    int fd = get_ksu_fd();
    printf("ksu driver fd: %d\n", fd);
    if (fd < 0) return 1;

    /* KPM load/unload can be used entirely without ksud (Ultra/Nova agnostic). */
    if (argc >= 3 && !strcmp(argv[1], "load")) {
        const char *args = argc > 3 ? argv[3] : "";
        int64_t ret = -1;
        struct ksu_kpm_cmd cmd = { .control_code = 1,
            .arg1 = (uint64_t)argv[2], .arg2 = (uint64_t)args,
            .result_code = (uint64_t)&ret };
        int rc = ioctl(fd, KSU_IOCTL_KPM, &cmd);
        printf("kpm load %s: rc=%d errno=%d (%s), result=%lld\n",
               argv[2], rc, errno, strerror(errno), (long long)ret);
        return rc;
    }
    if (argc >= 3 && !strcmp(argv[1], "unload")) {
        int64_t ret = -1;
        struct ksu_kpm_cmd cmd = { .control_code = 2,
            .arg1 = (uint64_t)argv[2], .result_code = (uint64_t)&ret };
        int rc = ioctl(fd, KSU_IOCTL_KPM, &cmd);
        printf("kpm unload %s: rc=%d errno=%d (%s), result=%lld\n",
               argv[2], rc, errno, strerror(errno), (long long)ret);
        return rc;
    }

    struct ksu_get_info_cmd info = {0};
    if (ioctl(fd, KSU_IOCTL_GET_INFO, &info) == 0)
        printf("KernelSU version=%u flags=0x%x features=0x%x uapi=%u\n",
               info.version, info.flags, info.features, info.uapi_version);

    char ver[256] = {0};
    if (ioctl(fd, KSU_IOCTL_GET_FULL_VERSION, ver) == 0)
        printf("full version: %s\n", ver);

    int64_t ret = -1;
    struct ksu_kpm_cmd numcmd = { .control_code = 3, .result_code = (uint64_t)&ret };
    int rc = ioctl(fd, KSU_IOCTL_KPM, &numcmd);
    printf("kpm num: rc=%d errno=%d (%s), result=%lld\n",
           rc, errno, strerror(errno), (long long)ret);

    char buf[1024] = {0};
    kpm_call(fd, 7, buf, sizeof(buf), "kpm version");
    if (buf[0]) printf("KPM loader version: %s\n", buf);
    return 0;
}
