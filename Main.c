/*
 * main.c - APatch / KernelPatch KPM for Garena Free Fire V7A
 *          Full-memory AoB scan + memory patch (no payload, no PC redirection).
 *
 * Logic:
 *   1. Watchdog finds the game by package name (cmdline contains "com.dts.freefireth").
 *   2. Wait CFG_PATCH_DELAY_MS for game to fully load.
 *   3. Scan ALL readable user memory regions (from /proc/<pid>/maps) for the
 *      101-byte V7A pattern.
 *   4. For each match, read 4 bytes at match-0xBC and write to match-0xB8.
 *   5. Verify the write by re-reading.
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
KPM_NAME("aimbot_head_kpm");
KPM_VERSION("1.0.0");
KPM_LICENSE("GPL v2");
KPM_AUTHOR("shrabonofficial");
KPM_DESCRIPTION("Free Fire V7A full-memory AoB scan + memory patch APatch KPM");

/* ======================= CONFIG ======================= */
#define CFG_WATCH_INTERVAL_MS   1000U
#define CFG_PATCH_DELAY_MS      15000U
#define CFG_RESCAN_INTERVAL_MS  5000U

#define GAME_PKG_HINT           "com.dts.freefireth"

#define KP_FOLL_FORCE           0x10U
#define KP_FOLL_WRITE           0x01U

#define READ_OFFSET             0xBC
#define WRITE_OFFSET            0xB8
#define MAX_MATCHES             32

/*
 * 101-byte V7A AoB pattern (Free Fire head aimbot).
 * "??" = wildcard.
 */
static const char V7A_PATTERN[] =
    "FF FF FF FF 00 00 00 00 00 00 00 00 00 00 00 00 "
    "00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 "
    "00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 "
    "00 00 00 00 00 00 00 00 00 00 00 00 ?? ?? ?? ?? "
    "?? ?? ?? 00 00 00 00 FF FF FF FF 00 00 00 00 00 "
    "00 00 00 00 00 00 00 00 ?? ?? ?? 00 00 00 00 ?? "
    "?? ?? ?? 00 00 00 00 ?? ?? ?? ?? 00 00 ?? ?? ?? "
    "?? ?? ?? ?? ?? ?? 00 00 00 00 ?? ?? ?? ?? ?? ?? "
    "?? ?? ?? ?? ?? ?? 00 00 00 00 00 00 A5 43";

/* ======================= KERNEL SYMBOLS ======================= */
static struct task_struct *g_init_task;
static int (*f_access_process_vm)(struct task_struct *, unsigned long, void *, int, unsigned int);
static struct task_struct *(*f_kthread_create_on_node)(int (*)(void *), void *, int, const char *, ...);
static int (*f_wake_up_process)(struct task_struct *);
static int (*f_kthread_stop)(struct task_struct *);
static void (*f_msleep)(unsigned int);
static u64 (*f_ktime_get_ns)(void);
static u64 (*f_ktime_get_mono_fast_ns)(void);
static u64 (*f_sched_clock)(void);
static struct file *(*f_filp_open)(const char *, int, int);
static int (*f_kernel_read)(struct file *, void *, unsigned long, loff_t *);
static int (*f_filp_close)(struct file *, void *);

#define SYM_RESOLVE(ptr, name) do { \
    (ptr) = (typeof(ptr))resolve_sym(name); \
    if (!(ptr)) pr_warn("[aimbot_kpm] symbol %s not found\n", name); \
} while (0)

/* ======================= RUNTIME STATE ======================= */
static volatile int g_stop;
static volatile int g_patch_done;
static int g_game_tgid;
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

static int hexval(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static u64 parse_hex(const char *s)
{
    u64 v = 0;
    while (*s) {
        int h = hexval(*s++);
        if (h < 0) break;
        v = (v << 4) | (u64)h;
    }
    return v;
}

static char *find_nl(char *s, char *end)
{
    while (s < end && *s != '\n') s++;
    return s < end ? s : 0;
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

static int read_proc_file(int tgid, const char *suffix, char *buf, int bufsz)
{
    char path[64];
    struct file *fp;
    loff_t pos = 0;
    int n;

    if (!f_filp_open || !f_kernel_read || !f_filp_close) return -1;

    snprintf(path, sizeof(path), "/proc/%d/%s", tgid, suffix);
    fp = f_filp_open(path, O_RDONLY, 0);
    if (IS_ERR(fp)) return -1;
    n = (int)f_kernel_read(fp, buf, bufsz - 1, &pos);
    f_filp_close(fp, 0);
    if (n < 0) return -1;
    buf[n] = '\0';
    return n;
}

static int vm_rw(struct task_struct *tsk, unsigned long addr, void *buf, int len, int write)
{
    unsigned int flags = KP_FOLL_FORCE | (write ? KP_FOLL_WRITE : 0U);
    return f_access_process_vm(tsk, addr, buf, len, flags);
}

/* ======================= GAME DETECTION (package only) ======================= */
static int verify_game_package(int tgid)
{
    char cmd[512];
    int n = read_proc_file(tgid, "cmdline", cmd, sizeof(cmd));
    if (n <= 0) {
        pr_info("[aimbot_kpm] pkg read failed tgid=%d n=%d\n", tgid, n);
        return 0;
    }
    int match = k_strcontains(cmd, GAME_PKG_HINT, (int)sizeof(cmd));
    if (match) {
        pr_info("[aimbot_kpm] pkg MATCH tgid=%d cmd=%.40s\n", tgid, cmd);
    }
    return match;
}

static int find_game_tgid(void)
{
    struct task_struct *p = g_init_task;
    int steps = 0;
    int checked = 0;
    const struct task_struct_offset *o = &task_struct_offset;

    if (!g_init_task || o->tasks_offset < 0 || o->tgid_offset < 0 ||
        o->pid_offset < 0 || o->mm_offset < 0) {
        pr_info("[aimbot_kpm] task_struct_offset invalid\n");
        return 0;
    }

    do {
        struct list_head *head = (struct list_head *)((uintptr_t)p + o->tasks_offset);
        p = (struct task_struct *)((uintptr_t)head->next - o->tasks_offset);
        if (!p || is_bad_address(p)) return 0;
        if (++steps > 8192) return 0;

        if (*(struct mm_struct **)((uintptr_t)p + o->mm_offset) == 0) continue;
        int tgid = *(int *)((uintptr_t)p + o->tgid_offset);
        int pid  = *(int *)((uintptr_t)p + o->pid_offset);
        if (tgid != pid || tgid <= 1) continue;

        checked++;
        if (verify_game_package(tgid)) {
            return tgid;
        }
    } while (p != g_init_task);

    if (checked > 0) {
        pr_info("[aimbot_kpm] find_game_tgid: checked %d leaders, no match\n", checked);
    }
    return 0;
}

static struct task_struct *find_task_by_tgid(int tgid)
{
    struct task_struct *p = g_init_task;
    int steps = 0;
    const struct task_struct_offset *o = &task_struct_offset;

    if (!g_init_task || o->tasks_offset < 0 || o->tgid_offset < 0 ||
        o->mm_offset < 0) return NULL;

    do {
        struct list_head *head = (struct list_head *)((uintptr_t)p + o->tasks_offset);
        p = (struct task_struct *)((uintptr_t)head->next - o->tasks_offset);
        if (!p || is_bad_address(p)) return NULL;
        if (++steps > 8192) return NULL;

        if (*(struct mm_struct **)((uintptr_t)p + o->mm_offset) == 0) continue;
        int p_tgid = *(int *)((uintptr_t)p + o->tgid_offset);
        if (p_tgid == tgid) return p;
    } while (p != g_init_task);
    return NULL;
}

/* ======================= AoB SCAN (full memory) ======================= */
static int parse_aob(const char *pat, u8 *bytes, u8 *mask, int maxlen)
{
    int n = 0;
    const char *p = pat;
    while (*p && n < maxlen) {
        while (*p == ' ') p++;
        if (!*p) break;
        if (p[0] == '?' && p[1] == '?') {
            bytes[n] = 0;
            mask[n] = 0;
            p += 2;
        } else {
            int hi = hexval(p[0]);
            int lo = hexval(p[1]);
            if (hi < 0 || lo < 0) break;
            bytes[n] = (u8)((hi << 4) | lo);
            mask[n] = 0xFF;
            p += 2;
        }
        n++;
    }
    return n;
}

/*
 * Full-memory AoB scan: walks ALL readable user memory regions from
 * /proc/<pid>/maps, not just libil2cpp.so.
 */
static u64 aob_scan_full(struct task_struct *tsk, const char *pattern, int max_results,
                         u64 *results, int *nresults)
{
    u8 pat[256], mask[256];
    int plen = parse_aob(pattern, pat, mask, sizeof(pat));
    if (plen <= 0) {
        pr_warn("[aimbot_kpm] aob: parse failed\n");
        return 0;
    }
    pr_info("[aimbot_kpm] aob: pattern length = %d bytes\n", plen);

    static char maps_buf[262144];  /* 256 KB for full maps */
    int tgid = *(int *)((uintptr_t)tsk + task_struct_offset.tgid_offset);
    int n = read_proc_file(tgid, "maps", maps_buf, sizeof(maps_buf));
    if (n <= 0) {
        pr_warn("[aimbot_kpm] aob: maps read failed\n");
        return 0;
    }

    static u8 chunk_buf[64 * 1024];
    int chunk_size = sizeof(chunk_buf);

    char *cur = maps_buf, *end = maps_buf + n;
    int found_count = 0;
    u64 first_found = 0;
    int regions_scanned = 0;
    u64 total_bytes = 0;

    while (cur < end && found_count < max_results) {
        char *nl = find_nl(cur, end);
        char *line_end = nl ? nl : end;
        *line_end = '\0';

        char *dash = (char *)strchr(cur, '-');
        if (!dash) {
            if (!nl) break;
            cur = nl + 1;
            continue;
        }

        u64 start = parse_hex(cur);
        u64 end_addr = parse_hex(dash + 1);
        char *sp = (char *)strchr(cur, ' ');
        if (!sp) {
            if (!nl) break;
            cur = nl + 1;
            continue;
        }

        char *perms = sp + 1;
        int readable = (perms[0] == 'r');
        u64 size = end_addr - start;

        /* Skip: not readable, too small, too big, kernel address */
        if (!readable || size < (u64)plen || size > (u64)(512 * 1024 * 1024)) {
            if (!nl) break;
            cur = nl + 1;
            continue;
        }
        if (start > 0x0000800000000000ULL) {
            if (!nl) break;
            cur = nl + 1;
            continue;
        }

        regions_scanned++;
        total_bytes += size;

        u64 off = start;
        while (off < end_addr && found_count < max_results) {
            int chunk = (end_addr - off > (u64)chunk_size) ? chunk_size : (int)(end_addr - off);
            int got = vm_rw(tsk, off, chunk_buf, chunk, 0);
            if (got != chunk) {
                off += chunk;
                continue;
            }
            for (int i = 0; i + plen <= chunk; i++) {
                int match = 1;
                for (int j = 0; j < plen; j++) {
                    if (mask[j] && chunk_buf[i + j] != pat[j]) {
                        match = 0;
                        break;
                    }
                }
                if (match) {
                    u64 match_addr = off + i;
                    if (found_count < max_results) {
                        results[found_count++] = match_addr;
                        if (found_count == 1) first_found = match_addr;
                    }
                    i += plen - 1;
                }
            }
            off += chunk;
        }
        if (!nl) break;
        cur = nl + 1;
    }

    *nresults = found_count;
    pr_info("[aimbot_kpm] aob: scanned %d regions (%llu MB), %d match(es)\n",
            regions_scanned, (u64)(total_bytes >> 20), found_count);
    if (found_count > 0) {
        pr_info("[aimbot_kpm] aob: first match = 0x%llx\n", (u64)first_found);
    }
    return first_found;
}

/* ======================= PATCH ======================= */
static int do_v7a_patch(void)
{
    int tgid = g_game_tgid;
    if (tgid <= 0) {
        pr_info("[aimbot_kpm] patch: no game tgid\n");
        return 0;
    }
    struct task_struct *tsk = find_task_by_tgid(tgid);
    if (!tsk) {
        pr_warn("[aimbot_kpm] patch: task not found for tgid=%d\n", tgid);
        return 0;
    }

    u64 results[MAX_MATCHES];
    int nresults = 0;
    aob_scan_full(tsk, V7A_PATTERN, MAX_MATCHES, results, &nresults);
    if (nresults == 0) {
        pr_info("[aimbot_kpm] patch: no match, will retry\n");
        return 0;
    }

    int patched = 0;
    for (int i = 0; i < nresults; i++) {
        u64 addr = results[i];
        int value = 0;
        if (vm_rw(tsk, addr - READ_OFFSET, &value, 4, 0) != 4) {
            pr_warn("[aimbot_kpm] patch[%d]: read 0x%llx failed\n",
                    i, (u64)(addr - READ_OFFSET));
            continue;
        }
        int value2 = value;
        if (vm_rw(tsk, addr - WRITE_OFFSET, &value2, 4, 1) != 4) {
            pr_warn("[aimbot_kpm] patch[%d]: write 0x%llx failed\n",
                    i, (u64)(addr - WRITE_OFFSET));
            continue;
        }
        int verify = 0;
        if (vm_rw(tsk, addr - WRITE_OFFSET, &verify, 4, 0) != 4) {
            pr_warn("[aimbot_kpm] patch[%d]: verify read failed\n", i);
            continue;
        }
        if (verify == value) {
            pr_info("[aimbot_kpm] patch[%d]: OK addr=0x%llx value=0x%x\n",
                    i, addr, value);
            patched++;
        } else {
            pr_warn("[aimbot_kpm] patch[%d]: verify mismatch (want 0x%x got 0x%x)\n",
                    i, value, verify);
        }
    }
    pr_info("[aimbot_kpm] patch: %d/%d patched\n", patched, nresults);
    return (patched > 0);
}

/* ======================= WATCHDOG ======================= */
static int game_watchdog(void *data)
{
    (void)data;
    int last_tgid = 0;
    int detected_ticks = 0;
    int rescan_ticks = 0;

    while (!g_stop) {
        int tgid = find_game_tgid();
        if (!tgid) {
            if (last_tgid) {
                pr_info("[aimbot_kpm] game closed (pid=%d)\n", last_tgid);
                g_game_tgid = 0;
                g_patch_done = 0;
                last_tgid = 0;
                detected_ticks = 0;
                rescan_ticks = 0;
            }
            f_msleep(CFG_WATCH_INTERVAL_MS);
            continue;
        }
        if (tgid != last_tgid) {
            last_tgid = tgid;
            g_game_tgid = tgid;
            g_patch_done = 0;
            detected_ticks = 0;
            rescan_ticks = 0;
            pr_info("[aimbot_kpm] GAME DETECTED: pid=%d\n", tgid);
        }
        if (!g_patch_done) {
            detected_ticks++;
            if (detected_ticks * CFG_WATCH_INTERVAL_MS >= CFG_PATCH_DELAY_MS) {
                rescan_ticks++;
                if (rescan_ticks == 1 ||
                    (rescan_ticks % (CFG_RESCAN_INTERVAL_MS / CFG_WATCH_INTERVAL_MS)) == 0) {
                    pr_info("[aimbot_kpm] scan attempt #%d\n", rescan_ticks);
                    if (do_v7a_patch()) {
                        g_patch_done = 1;
                        pr_info("[aimbot_kpm] patch SUCCESS\n");
                    }
                }
            }
        }
        f_msleep(CFG_WATCH_INTERVAL_MS);
    }
    return 0;
}

/* ======================= CTL0 / INIT / EXIT ======================= */
static long aimbot_ctl0(const char *args, char *__user out_msg, int outlen)
{
    (void)args;
    (void)out_msg;
    (void)outlen;
    return 0;
}

static long aimbot_init(const char *args, const char *event, void *__user reserved)
{
    (void)args;
    (void)event;
    (void)reserved;
    pr_info("[aimbot_kpm] init\n");

    g_init_task = (struct task_struct *)resolve_sym("init_task");
    if (!g_init_task) g_init_task = (struct task_struct *)resolve_sym("__init_task");
    SYM_RESOLVE(f_access_process_vm, "access_process_vm");
    SYM_RESOLVE(f_kthread_create_on_node, "kthread_create_on_node");
    SYM_RESOLVE(f_wake_up_process, "wake_up_process");
    SYM_RESOLVE(f_kthread_stop, "kthread_stop");
    SYM_RESOLVE(f_msleep, "msleep");

    SYM_RESOLVE(f_ktime_get_ns, "ktime_get_ns");
    if (!f_ktime_get_ns) {
        SYM_RESOLVE(f_ktime_get_mono_fast_ns, "ktime_get_mono_fast_ns");
        if (f_ktime_get_mono_fast_ns) {
            f_ktime_get_ns = (u64 (*)(void))f_ktime_get_mono_fast_ns;
            pr_info("[aimbot_kpm] using ktime_get_mono_fast_ns\n");
        } else {
            SYM_RESOLVE(f_sched_clock, "sched_clock");
            if (f_sched_clock) {
                f_ktime_get_ns = (u64 (*)(void))f_sched_clock;
                pr_info("[aimbot_kpm] using sched_clock\n");
            }
        }
    }
    SYM_RESOLVE(f_filp_open, "filp_open");
    SYM_RESOLVE(f_kernel_read, "kernel_read");
    SYM_RESOLVE(f_filp_close, "filp_close");

    if (!g_init_task || !f_access_process_vm ||
        !f_kthread_create_on_node || !f_wake_up_process || !f_kthread_stop ||
        !f_msleep || !f_filp_open || !f_kernel_read || !f_filp_close) {
        pr_err("[aimbot_kpm] required symbols missing\n");
        return -EINVAL;
    }

    g_stop = 0;
    g_patch_done = 0;
    g_watch_task = f_kthread_create_on_node(game_watchdog, 0, -1, "aimbot_kpm_wd");
    if (IS_ERR(g_watch_task) || !g_watch_task) {
        pr_err("[aimbot_kpm] kthread create failed\n");
        return -ENOMEM;
    }
    f_wake_up_process(g_watch_task);
    pr_info("[aimbot_kpm] watchdog running\n");
    return 0;
}

static long aimbot_exit(void *__user reserved)
{
    (void)reserved;
    g_stop = 1;
    if (g_watch_task && !IS_ERR(g_watch_task)) {
        f_kthread_stop(g_watch_task);
        g_watch_task = 0;
    }
    pr_info("[aimbot_kpm] unloaded\n");
    return 0;
}

KPM_INIT(aimbot_init);
KPM_CTL0(aimbot_ctl0);
KPM_EXIT(aimbot_exit);
