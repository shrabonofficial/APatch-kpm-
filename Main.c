/*
 * Main.c — APatch / KernelPatch KPM (Gboard Free Fire V7A)
 *          New AImbot Method (Pushpa GG) + auto-launch of /data/local/tmp/aimbot_mobile
 *
 * Logic:
 *   - Watch for com.dts.freefireth
 *   - On detect: start /data/local/tmp/aimbot_mobile via call_usermodehelper
 *   - On game close: leave helper to stop itself (daemon loop in helper)
 *   - Also provides ctl0 status
 *
 * Kernel : Linux 4.9.337-MiThorium aarch64
 * Target : com.dts.freefireth (ARMv7a 32-bit)
 */

#include <compiler.h>
#include <kpmodule.h>
#include <kallsyms.h>
#include <kputils.h>
#include <log.h>
#include <hook.h>
#include <linux/sched.h>
#include <linux/mm_types.h>
#include <linux/uaccess.h>
#include <linux/fs.h>
#include <linux/err.h>
#include <linux/printk.h>
#include <linux/kernel.h>
#include <linux/string.h>
#include <asm/current.h>
#include <asm/ptrace.h>
#include <asm/barrier.h>
#include <uapi/asm-generic/unistd.h>
#include <uapi/asm-generic/errno.h>

/* ======================= METADATA ======================= */
KPM_NAME("aimbot_launcher_kpm");
KPM_VERSION("2.0.0");
KPM_LICENSE("GPL v2");
KPM_AUTHOR("shrabonofficial");
KPM_DESCRIPTION("Free Fire V7A launcher KPM: auto-start /data/local/tmp/aimbot_mobile");

/* ======================= CONFIG ======================= */
#define GAME_PKG_HINT               "com.dts.freefireth"
#define HELPER_PATH                 "/data/local/tmp/aimbot_mobile"

#define CFG_WATCH_INTERVAL_MS       1000U
#define CFG_CMD_LINE_MAX            1024
#define CFG_PATH_MAX                64

/* ======================= KERNEL SYMBOLS ======================= */
static struct task_struct *g_init_task;
static struct task_struct *(*f_kthread_create_on_node)(int (*)(void *), void *, int, const char *, ...);
static int (*f_wake_up_process)(struct task_struct *);
static int (*f_kthread_stop)(struct task_struct *);
static bool (*f_kthread_should_stop)(void);
static void (*f_msleep)(unsigned int);
static struct file *(*f_filp_open)(const char *, int, int);
static int (*f_kernel_read)(struct file *, void *, unsigned long, loff_t *);
static int (*f_filp_close)(struct file *, void *);
static int (*f_call_usermodehelper)(const char *path, char **argv, char **envp, int wait);

#define SYM_RESOLVE(ptr, name) do { \
    (ptr) = (typeof(ptr))resolve_sym(name); \
    if (!(ptr)) pr_warn("[aimbot_kpm] symbol %s not found\n", name); \
} while (0)

/* ======================= RUNTIME STATE ======================= */
static volatile int g_stop;
static int g_game_tgid;
static int g_helper_started;
static struct task_struct *g_watch_task;

/* ======================= HELPERS ======================= */
static int k_strcontains(const char *hay, const char *needle, int maxlen)
{
    int n = 0;
    while (needle[n]) n++;
    if (!n) return 1;
    for (int i = 0; i + n <= maxlen && hay[i]; i++) {
        int j = 0;
        while (j < n && hay[i + j] == needle[j]) j++;
        if (j == n) return 1;
    }
    return 0;
}

static unsigned long resolve_sym(const char *name)
{
    unsigned long a = kallsyms_lookup_name(name);
    if (a) return a;
    char buf[128];
    snprintf(buf, sizeof(buf), "%s.cfi_jt", name);
    a = kallsyms_lookup_name(buf);
    if (a) return a;
    snprintf(buf, sizeof(buf), "__arm64_%s", name);
    return kallsyms_lookup_name(buf);
}

static int read_proc_all(int tgid, const char *suffix, char *buf, int bufsz)
{
    char path[CFG_PATH_MAX];
    struct file *fp;
    loff_t pos = 0;
    int n;

    if (!f_filp_open || !f_kernel_read || !f_filp_close) return -1;

    snprintf(path, sizeof(path), "/proc/%d/%s", tgid, suffix);
    fp = f_filp_open(path, O_RDONLY, 0);
    if (IS_ERR(fp)) return -1;
    n = (int)f_kernel_read(fp, buf, (unsigned long)(bufsz - 1), &pos);
    f_filp_close(fp, 0);
    if (n < 0) return -1;
    buf[n] = '\0';
    return n;
}

/* ======================= GAME DETECT ======================= */
static int verify_game_package(int tgid)
{
    char cmd[CFG_CMD_LINE_MAX];
    int n = read_proc_all(tgid, "cmdline", cmd, sizeof(cmd));
    if (n <= 0) return 0;
    return k_strcontains(cmd, GAME_PKG_HINT, (int)sizeof(cmd));
}

static int find_game_tgid(void)
{
    struct task_struct *p = g_init_task;
    int steps = 0;
    unsigned long tasks_off = (unsigned long)(long)task_struct_offset.tasks_offset;
    unsigned long tgid_off  = (unsigned long)(long)task_struct_offset.tgid_offset;
    unsigned long pid_off   = (unsigned long)(long)task_struct_offset.pid_offset;

    if (!g_init_task) return 0;
    if (task_struct_offset.tasks_offset < 0) return 0;
    if (task_struct_offset.tgid_offset < 0) return 0;
    if (task_struct_offset.pid_offset < 0) return 0;

    do {
        struct list_head *head = (struct list_head *)((unsigned long)(uintptr_t)p + tasks_off);
        struct task_struct *next = (struct task_struct *)((unsigned long)(uintptr_t)head->next - tasks_off);
        if (!next || is_bad_address(next)) return 0;
        p = next;
        if (++steps > 8192) return 0;

        int tgid = *(int *)((unsigned long)(uintptr_t)p + tgid_off);
        int pid  = *(int *)((unsigned long)(uintptr_t)p + pid_off);
        if (tgid != pid || tgid <= 1) continue;

        if (verify_game_package(tgid)) {
            return tgid;
        }
    } while (p != g_init_task);

    return 0;
}

/* ======================= LAUNCH HELPER ======================= */
static void start_helper(void)
{
    static char *argv[] = { HELPER_PATH, NULL };
    static char *envp[] = {
        "HOME=/",
        "PATH=/sbin:/system/bin:/system/xbin:/data/local/tmp",
        "ANDROID_ROOT=/system",
        "ANDROID_DATA=/data",
        NULL
    };
    int ret;

    if (!f_call_usermodehelper) {
        pr_warn("[aimbot_kpm] call_usermodehelper not resolved\n");
        return;
    }
    if (g_helper_started) return;

    ret = f_call_usermodehelper(argv[0], argv, envp, 0 /* UMH_NO_WAIT */);
    pr_info("[aimbot_kpm] call_usermodehelper ret=%d\n", ret);
    if (ret == 0)
        g_helper_started = 1;
}

/* ======================= WATCHDOG ======================= */
static int game_watchdog(void *data)
{
    int last_tgid = 0;
    (void)data;

    while (!g_stop && !(f_kthread_should_stop && f_kthread_should_stop())) {
        int tgid = find_game_tgid();

        if (tgid > 0) {
            if (tgid != last_tgid) {
                pr_info("[aimbot_kpm] GAME DETECTED: pid=%d\n", tgid);
                last_tgid = tgid;
                g_game_tgid = tgid;
                start_helper();
            }
        } else if (last_tgid != 0) {
            pr_info("[aimbot_kpm] game closed (pid=%d)\n", last_tgid);
            last_tgid = 0;
            g_game_tgid = 0;
            /* helper will exit by itself (daemon loop) */
            g_helper_started = 0;
        }

        f_msleep(CFG_WATCH_INTERVAL_MS);
    }
    return 0;
}

/* ======================= CTL0 ======================= */
static long aimbot_ctl0(const char *args, char *__user out_msg, int outlen)
{
    char buf[256];
    int n, copy;

    (void)args;
    if (!out_msg || outlen <= 0) return 0;

    n = snprintf(buf, sizeof(buf),
        "state=%s tgid=%d helper=%d",
        g_game_tgid ? "running" : "idle",
        g_game_tgid, g_helper_started);

    copy = n;
    if (copy > (int)sizeof(buf) - 1) copy = (int)sizeof(buf) - 1;
    if (copy > outlen) copy = outlen;

    compat_copy_to_user(out_msg, buf, copy);
    return 0;
}

/* ======================= INIT ======================= */
static long aimbot_init(const char *args, const char *event, void *__user reserved)
{
    (void)args;
    (void)event;
    (void)reserved;

    pr_info("[aimbot_kpm] init (v2.0.0 launcher)\n");

    g_init_task = (struct task_struct *)resolve_sym("init_task");
    if (!g_init_task) g_init_task = (struct task_struct *)resolve_sym("__init_task");
    SYM_RESOLVE(f_kthread_create_on_node, "kthread_create_on_node");
    SYM_RESOLVE(f_wake_up_process, "wake_up_process");
    SYM_RESOLVE(f_kthread_stop, "kthread_stop");
    SYM_RESOLVE(f_kthread_should_stop, "kthread_should_stop");
    SYM_RESOLVE(f_msleep, "msleep");
    SYM_RESOLVE(f_filp_open, "filp_open");
    SYM_RESOLVE(f_kernel_read, "kernel_read");
    SYM_RESOLVE(f_filp_close, "filp_close");
    SYM_RESOLVE(f_call_usermodehelper, "call_usermodehelper");

    if (!g_init_task ||
        !f_kthread_create_on_node || !f_wake_up_process || !f_kthread_stop ||
        !f_msleep || !f_filp_open || !f_kernel_read || !f_filp_close) {
        pr_err("[aimbot_kpm] required symbols missing\n");
        return -EINVAL;
    }
    if (!f_call_usermodehelper) {
        pr_warn("[aimbot_kpm] call_usermodehelper unavailable; helper will not start\n");
    }

    if (task_struct_offset.tasks_offset < 0 ||
        task_struct_offset.tgid_offset < 0 ||
        task_struct_offset.pid_offset < 0) {
        pr_err("[aimbot_kpm] task_struct_offset invalid\n");
        return -EINVAL;
    }

    g_stop = 0;
    g_game_tgid = 0;
    g_helper_started = 0;

    g_watch_task = f_kthread_create_on_node(game_watchdog, 0, -1, "aimbot_kpm_wd");
    if (IS_ERR(g_watch_task) || !g_watch_task) {
        pr_err("[aimbot_kpm] kthread create failed\n");
        return -ENOMEM;
    }
    f_wake_up_process(g_watch_task);
    pr_info("[aimbot_kpm] watchdog running\n");
    return 0;
}

/* ======================= EXIT ======================= */
static long aimbot_exit(void *__user reserved)
{
    (void)reserved;
    g_stop = 1;
    if (g_watch_task && !IS_ERR(g_watch_task)) {
        f_kthread_stop(g_watch_task);
        g_watch_task = 0;
    }
    g_game_tgid = 0;
    g_helper_started = 0;
    pr_info("[aimbot_kpm] unloaded\n");
    return 0;
}

KPM_INIT(aimbot_init);
KPM_CTL0(aimbot_ctl0);
KPM_EXIT(aimbot_exit);
