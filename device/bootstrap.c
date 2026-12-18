// DWRoot bootstrap: runs as root via dfroot.ko's call_usermodehelper.
// Reads a simple key=value config (written by the Windows tool before running
// the exploit) and launches the SU manager's ksud late-load.
#include <dirent.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

#define BLKROSET    0x125d
#define KSUD        "/data/adb/ksud"
#define MODULES_DIR "/data/adb/modules"

/* stage directory: adb/shell layout or app (device-protected storage) layout.
 * Probed at runtime by the presence of dwroot.conf.
 * Uses a small ring of buffers: callers routinely hold several returned paths
 * at once (ksud + module + root.sh), so a single static buffer is not safe. */
static const char *g_stage = NULL;

static const char *stage_path(const char *name)
{
    static char bufs[8][256];
    static unsigned slot;
    char *buf = bufs[slot++ & 7];
    snprintf(buf, 256, "%s/%s", g_stage, name);
    return buf;
}

struct config {
    char su_manager[128]; // e.g. com.sukisu.nova
    char kmi[32];         // e.g. android15-6.6
    char run_id[24];      // unique per exploit run
    int  soft_reboot;
    int  disable_modules;
    int  allow_shell;
    int  kpm;             /* load KPM-enabled kernelsu.ko directly, no late-load */
};

static void defaults(struct config *c) {
    strcpy(c->su_manager, "com.sukisu.nova");
    strcpy(c->kmi, "android15-6.6");
    /* derive the real KMI from uname: 6.6.118-android15-8-... -> android15-6.6 */
    struct utsname u;
    if (uname(&u) == 0) {
        int maj = 0, min = 0, andr = 0;
        const char *a = strstr(u.release, "-android");
        if (a && sscanf(u.release, "%d.%d", &maj, &min) == 2) {
            andr = atoi(a + 8);
            if (andr > 0) snprintf(c->kmi, sizeof(c->kmi), "android%d-%d.%d", andr, maj, min);
        }
    }
    c->run_id[0] = '\0';
    c->soft_reboot = 0;
    c->disable_modules = 0;
    c->allow_shell = 1;
    c->kpm = 0;
}

static int read_config(struct config *c) {
    defaults(c);
    if (!g_stage) return 0;   /* defaults + env only (no conf staged) */
    int fd = open(stage_path("dwroot.conf"), O_RDONLY);
    if (fd < 0) return 0;     /* conf optional: env-driven mode */
    char buf[2048];
    int n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return -1;
    buf[n] = '\0';

    char *save = NULL;
    for (char *line = strtok_r(buf, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
        char *eq = strchr(line, '=');
        if (!eq) continue;
        *eq = '\0';
        const char *key = line, *val = eq + 1;
        if (!strcmp(key, "su_manager"))
            snprintf(c->su_manager, sizeof(c->su_manager), "%s", val);
        else if (!strcmp(key, "kmi"))
            snprintf(c->kmi, sizeof(c->kmi), "%s", val);
        else if (!strcmp(key, "soft_reboot"))
            c->soft_reboot = !strcmp(val, "1");
        else if (!strcmp(key, "disable_modules"))
            c->disable_modules = !strcmp(val, "1");
        else if (!strcmp(key, "allow_shell"))
            c->allow_shell = !strcmp(val, "1");
        else if (!strcmp(key, "kpm"))
            c->kpm = !strcmp(val, "1");
        else if (!strcmp(key, "run_id"))
            snprintf(c->run_id, sizeof(c->run_id), "%s", val);
    }
    return 0;
}

static int adopt_zygote_env(void)
{
    FILE *f = popen("pidof zygote64 zygote", "r");
    if (!f) return -1;
    int pid = 0;
    fscanf(f, "%d", &pid);
    pclose(f);
    if (!pid) return -1;

    char path[32];
    snprintf(path, sizeof(path), "/proc/%d/environ", pid);
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    static char buf[16384];
    int n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return -1;
    buf[n] = '\0';
    for (char *p = buf, *end = buf + n; p < end; p += strlen(p) + 1)
        putenv(p);
    return 0;
}

static int should_ro(const char *name)
{
    size_t len = strlen(name);
    if (!strcmp(name, "super"))  return 1;
    if (!strcmp(name, "misc"))   return 1;
    if (!strcmp(name, "steady")) return 1;
    if (len >= 2 && name[len - 2] == '_' &&
        (name[len - 1] == 'a' || name[len - 1] == 'b'))
        return 1;
    return 0;
}

static int set_partitions_ro(void)
{
    DIR *dir = opendir("/dev/block/by-name");
    if (!dir)
        return -1;

    struct dirent *ent;
    while ((ent = readdir(dir))) {
        if (!should_ro(ent->d_name))
            continue;

        char path[128];
        snprintf(path, sizeof(path), "/dev/block/by-name/%s", ent->d_name);

        int fd = open(path, O_RDONLY);
        if (fd < 0)
            continue;

        struct stat st;
        if (fstat(fd, &st) == 0 && S_ISBLK(st.st_mode)) {
            int on = 1;
            ioctl(fd, BLKROSET, &on);
        }
        close(fd);
    }

    closedir(dir);
    return 0;
}

static int late_load_running(void)
{
    DIR *d = opendir("/proc");
    if (!d)
        return 0;
    struct dirent *e;
    char path[64], buf[256];
    int found = 0;
    while ((e = readdir(d)) != NULL) {
        char *end;
        strtol(e->d_name, &end, 10);
        if (*end) continue;
        snprintf(path, sizeof(path), "/proc/%s/cmdline", e->d_name);
        int fd = open(path, O_RDONLY | O_CLOEXEC);
        if (fd < 0) continue;
        int n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        if (n <= 0) continue;
        buf[n] = '\0';
        for (int i = 0; i < n; i++)
            if (!buf[i]) buf[i] = ' ';
        if (strstr(buf, "ksud") && strstr(buf, "late-load")) {
            found = 1;
            break;
        }
    }
    closedir(d);
    return found;
}

static int run_ctx(const char *ctx, char *const argv[])
{
    pid_t pid = fork();
    if (pid < 0)
        return -1;
    if (pid == 0) {
        int lf = open("/dev/bootexec.log", O_CREAT | O_WRONLY | O_APPEND, 0666);
        if (lf >= 0) { dup2(lf, 1); dup2(lf, 2); close(lf); }
        if (ctx) {
            int fd = open("/proc/self/attr/exec", O_WRONLY);
            if (fd >= 0) { write(fd, ctx, strlen(ctx)); close(fd); }
        }
        execv(argv[0], argv);
        _exit(127);
    }
    int status;
    waitpid(pid, &status, 0);
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

static void touch(const char *path)
{
    int fd = open(path, O_CREAT | O_WRONLY, 0666);
    if (fd >= 0)
        close(fd);
}

/* persistent log - unlike /dev markers this survives soft-reboot */
static void blog(const char *msg)
{
    int fd = open("/dev/dfblog", O_CREAT | O_WRONLY | O_APPEND, 0666);
    if (fd < 0) return;
    write(fd, msg, strlen(msg));
    write(fd, "\n", 1);
    close(fd);
}

/* Mark every installed module disabled before ksud runs. A broken module
 * otherwise loads on the next boot and bootloops the device. */
static int disable_modules(void)
{
    DIR *dir = opendir(MODULES_DIR);
    if (!dir)
        return -1;

    struct dirent *ent;
    while ((ent = readdir(dir))) {
        if (ent->d_name[0] == '.')
            continue;
        char path[256];
        snprintf(path, sizeof(path), MODULES_DIR "/%s/disable", ent->d_name);
        touch(path);
    }
    closedir(dir);
    return 0;
}

int main(void)
{
    /* stage dir decided by the umh shell (supports app nativeLibraryDir) */
    int sfd = open("/dev/dwstage", O_RDONLY);
    static char stage_buf[192];
    if (sfd >= 0) {
        int n = read(sfd, stage_buf, sizeof(stage_buf) - 1);
        close(sfd);
        if (n > 0) { stage_buf[n] = '\0'; g_stage = stage_buf; }
    }
    if (!g_stage) {
        static const char *const candidates[] = {
            "/data/local/tmp/dwroot",
            "/data/user_de/0/dw.root",
        };
        for (size_t i = 0; i < sizeof(candidates)/sizeof(candidates[0]); i++) {
            char p[192];
            snprintf(p, sizeof(p), "%s/dwroot.conf", candidates[i]);
            if (access(p, F_OK) == 0) { g_stage = candidates[i]; break; }
        }
    }
    touch("/dev/dfm1");
    blog("bootstrap: start");
    struct config cfg;
    read_config(&cfg);
    /* KO-provided env takes priority over conf (no-conf native lib mode) */
    const char *fw = getenv("DW_FW");
    if (fw && *fw) snprintf(cfg.su_manager, sizeof(cfg.su_manager), "%s", fw);
    const char *run = getenv("DW_RUN");
    if (run && *run) snprintf(cfg.run_id, sizeof(cfg.run_id), "%s", run);
    const char *kpm = getenv("DW_KPM");
    if (kpm && *kpm) cfg.kpm = !strcmp(kpm, "1");
    blog(cfg.su_manager);

    touch("/dev/dfm2");
    if (adopt_zygote_env())
        touch("/dev/dfmw0");

    touch("/dev/dfm3");
    if (set_partitions_ro())
        touch("/dev/dfmw1");

    if (cfg.disable_modules) {
        touch("/dev/dfm4");
        if (disable_modules()) {
            touch("/dev/dfme1");
            return 1;
        }
    }

    touch("/dev/dfm5");
    blog("bootstrap: late-load starting");

    /* locate ksud: staged file, or APK-packaged native lib variant */
    const char *ksud_path = stage_path("ksud");
    if (access(ksud_path, X_OK) != 0) {
        ksud_path = stage_path(strstr(cfg.su_manager, "sukisu")
                               ? "libksud_suki.so" : "libksud_ksu.so");
    }

    char *late_load_argv[16];
    int i = 0;
    late_load_argv[i++] = (char *)ksud_path;
    if (cfg.kpm) {
        /* KPM path: never load the stock stub kernelsu.ko first. Ins mod the
         * full KPM-enabled build directly, then run userspace init stages.
         * Do NOT rmmod/replace a live kernelsu.ko - that crashes the device. */
        const char *kpm_ko = stage_path("kpm.ko");
        if (access(kpm_ko, F_OK) != 0) kpm_ko = stage_path("libkpm.so");
        late_load_argv[i++] = "insmod";
        late_load_argv[i++] = (char *)kpm_ko;
        late_load_argv[i++] = "allow_shell=1";
        late_load_argv[i] = NULL;
    } else {
        late_load_argv[i++] = "late-load";
        late_load_argv[i++] = "--kmi";
        late_load_argv[i++] = cfg.kmi;
        if (cfg.allow_shell)
            late_load_argv[i++] = "--allow-shell";
        late_load_argv[i++] = "--package-name";
        late_load_argv[i++] = cfg.su_manager;
        late_load_argv[i] = NULL;
    }

    int exec_rc = run_ctx(NULL, late_load_argv);
    {
        char rcb[160];
        snprintf(rcb, sizeof(rcb), "bootstrap: exec rc=%d kpm=%d manager=%s",
                 exec_rc, cfg.kpm, cfg.su_manager);
        blog(rcb);
    }
    if (exec_rc == 0) {
        touch("/dev/dfm6");
        blog(cfg.kpm ? "bootstrap: KPM module loaded" : "bootstrap: late-load OK");
        if (cfg.kpm) {
            char *stage_argv[] = { (char *)ksud_path, NULL, NULL };
            static const char *const stages[] = { "post-fs-data", "services", "boot-completed" };
            for (size_t s = 0; s < sizeof(stages)/sizeof(stages[0]); s++) {
                stage_argv[1] = (char *)stages[s];
                run_ctx(NULL, stage_argv);
            }
        }
        /* post-late-load hook: su is now available; root.sh uses it to
         * install manager APKs and run any other root customization. */
        if (0 && access(stage_path("root.sh"), F_OK) == 0) {
            touch("/dev/rootsh_seen");
            int r = run_ctx("u:r:ksu:s0", (char *[]){ "/system/bin/sh", (char *)stage_path("root.sh"), NULL });
            char b[64];
            snprintf(b, sizeof(b), "bootstrap: root.sh exit=%d", r);
            blog(b);
            touch("/dev/dfmr");
        }
        if (cfg.soft_reboot) {
            while (late_load_running()) sleep(1);
            run_ctx("u:r:ksu:s0", (char *[]){ KSUD, "soft-reboot", NULL });
        }
    } else {
        touch("/dev/dfme2");
        blog("bootstrap: late-load FAILED");
        char fail[64];
        snprintf(fail, sizeof(fail), "/dev/dwfail%s", cfg.run_id);
        touch(fail);
        return 1;
    }

    char done[64];
    snprintf(done, sizeof(done), "/dev/dwdone%s", cfg.run_id);
    touch(done);
    return 0;
}
