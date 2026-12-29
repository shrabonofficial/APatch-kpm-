/*
 * Main.c - APatch / KernelPatch KPM (Garena Free Fire V7A)
 *          Crash-safe full-memory AoB scan + neck offset patch.
 *
 * Kernel : Linux 4.9.337-MiThorium aarch64
 * Target : com.dts.freefireth (ARMv7a 32-bit)
 * Loader : APatch / KernelPatch (KPM ABI)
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
KPM_VERSION("1.5.0");
KPM_LICENSE("GPL v2");
KPM_AUTHOR("shrabonofficial");
KPM_DESCRIPTION("Free Fire V7A AoB scan + neck offset patch (crash-safe)");

/* ======================= CONFIG ======================= */
#define OFFSET_USE_PLUS             1

#define CFG_WATCH_INTERVAL_MS       1000U
#define CFG_PATCH_DELAY_MS          15000U
#define CFG_RESCAN_INTERVAL_MS      5000U
#define CFG_MAX_REGION_SIZE         (128UL * 1024UL * 1024UL)
#define CFG_MAPS_CHUNK              4096UL
#define CFG_AOB_CHUNK               (16 * 1024)
#define CFG_CMD_LINE_MAX            1024
#define CFG_PATH_MAX                64

#define GAME_PKG_HINT               "com.dts.freefireth"

#define KP_FOLL_FORCE               0x10U
#define KP_FOLL_WRITE               0x01U

#define READ_OFFSET                 0xBCU
#define WRITE_OFFSET                0xB8U
#define MAX_MATCHES                 8U
#define USER_32BIT_ADDR_LIMIT       0x00000000FFFFF000ULL

/* ======================= V7A PATTERN ======================= */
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
static bool (*f_kthread_should_stop)(void);
static void (*f_msleep)(unsigned int);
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

static volatile unsigned int g_scans;
static volatile unsigned int g_matches;
static volatile unsigned int g_patched;
static volatile int g_last_err;

static int g_offsets_logged;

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

static u64 parse_hex(const char *s, const char **endp)
{
    u64 v = 0;
    const char *p = s;
    while (*p) {
        int h = hexval(*p);
        if (h < 0) break;
        v = (v << 4) | (u64)h;
        p++;
    }
    if (endp) *endp = p;
    return v;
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

static int read_proc_chunk(int tgid, const char *suffix, loff_t *pos,
                           char *buf, unsigned long len)
{
    char path[CFG_PATH_MAX];
    struct file *fp;
    int n;

    if (!f_filp_open || !f_kernel_read || !f_filp_close) return -1;

    snprintf(path, sizeof(path), "/proc/%d/%s", tgid, suffix);
    fp = f_filp_open(path, O_RDONLY, 0);
    if (IS_ERR(fp)) return -1;
    n = (int)f_kernel_read(fp, buf, len, pos);
    f_filp_close(fp, 0);
    if (n < 0) return -1;
    return n;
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

static int vm_rw(struct task_struct *tsk, unsigned long addr, void *buf, int len, int write)
{
    unsigned int flags = KP_FOLL_FORCE | (write ? KP_FOLL_WRITE : 0U);
    return f_access_process_vm(tsk, addr, buf, len, flags);
}

static u64 apply_offset(u64 base, u32 off)
{
#if OFFSET_USE_PLUS
    return base + (u64)off;
#else
    if (base < (u64)off) return 0;
    return base - (u64)off;
#endif
}

/* ======================= OFFSET VALIDATION ======================= */
static int offsets_valid(void)
{
    if (!g_init_task) return 0;
    if (task_struct_offset.tasks_offset < 0) return 0;
    if (task_struct_offset.tgid_offset < 0) return 0;
    if (task_struct_offset.pid_offset < 0) return 0;
    return 1;
}

static void log_offsets_once(void)
{
    if (g_offsets_logged) return;
    g_offsets_logged = 1;
    pr_info("[aimbot_kpm] offsets: tasks=%d comm=%d tgid=%d pid=%d mm=%d\n",
            (int)task_struct_offset.tasks_offset,
            (int)task_struct_offset.comm_offset,
            (int)task_struct_offset.tgid_offset,
            (int)task_struct_offset.pid_offset,
            (int)task_struct_offset.mm_offset);
}

/* ======================= GAME DETECTION ======================= */
static int verify_game_package(int tgid)
{
    char cmd[CFG_CMD_LINE_MAX];
    int n = read_proc_all(tgid, "cmdline", cmd, sizeof(cmd));
    if (n <= 0) return 0;
    return k_strcontains(cmd, GAME_PKG_HINT, (int)sizeof(cmd));
}

/* NOTE: use unsigned long for pointer arithmetic offsets (no intptr_t) */
static int find_game_tgid(void)
{
    struct task_struct *p = g_init_task;
    int steps = 0;
    int checked = 0;
    unsigned long tasks_off;
    unsigned long tgid_off;
    unsigned long pid_off;

    if (!offsets_valid()) return 0;

    tasks_off = (unsigned long)(long)task_struct_offset.tasks_offset;
    tgid_off  = (unsigned long)(long)task_struct_offset.tgid_offset;
    pid_off   = (unsigned long)(long)task_struct_offset.pid_offset;

    do {
        struct list_head *head = (struct list_head *)((unsigned long)(uintptr_t)p + tasks_off);
        struct task_struct *next = (struct task_struct *)((unsigned long)(uintptr_t)head->next - tasks_off);
        if (!next || is_bad_address(next)) return 0;
        p = next;
        if (++steps > 8192) return 0;

        int tgid = *(int *)((unsigned long)(uintptr_t)p + tgid_off);
        int pid  = *(int *)((unsigned long)(uintptr_t)p + pid_off);
        if (tgid != pid || tgid <= 1) continue;

        checked++;
        if (verify_game_package(tgid)) {
            pr_info("[aimbot_kpm] pkg MATCH tgid=%d\n", tgid);
            return tgid;
        }
    } while (p != g_init_task);

    if (checked > 0)
        pr_info("[aimbot_kpm] find_game_tgid: checked %d leaders, no match\n", checked);
    return 0;
}

static struct task_struct *find_task_by_tgid(int tgid)
{
    struct task_struct *p = g_init_task;
    int steps = 0;
    unsigned long tasks_off;
    unsigned long tgid_off;

    if (!offsets_valid()) return NULL;

    tasks_off = (unsigned long)(long)task_struct_offset.tasks_offset;
    tgid_off  = (unsigned long)(long)task_struct_offset.tgid_offset;

    do {
        struct list_head *head = (struct list_head *)((unsigned long)(uintptr_t)p + tasks_off);
        struct task_struct *next = (struct task_struct *)((unsigned long)(uintptr_t)head->next - tasks_off);
        if (!next || is_bad_address(next)) return NULL;
        p = next;
        if (++steps > 8192) return NULL;

        int p_tgid = *(int *)((unsigned long)(uintptr_t)p + tgid_off);
        if (p_tgid == tgid) return p;
    } while (p != g_init_task);
    return NULL;
}

/* ======================= AoB SCAN ======================= */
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

static u64 aob_scan_streamed(struct task_struct *tsk, const char *pattern,
                             int max_results, u64 *results, int *nresults)
{
    u8 pat[256], mask[256];
    int plen = parse_aob(pattern, pat, mask, sizeof(pat));
    unsigned long tgid_off;
    int tgid;
    loff_t pos = 0;

    static char s_maps_chunk[CFG_MAPS_CHUNK + 1U];
    static u8   s_scan_buf[CFG_AOB_CHUNK + 1];
    static char s_combined[2U * CFG_MAPS_CHUNK + 1U];
    static char s_partial[CFG_MAPS_CHUNK + 1U];

    char *maps_chunk = s_maps_chunk;
    u8 *scan_buf = s_scan_buf;
    char *partial = s_partial;
    int partial_len = 0;

    int found_count = 0;
    u64 first_found = 0;
    int regions_scanned = 0;
    u64 total_bytes = 0;

    if (plen <= 0) {
        pr_warn("[aimbot_kpm] aob: parse failed\n");
        g_last_err = -EINVAL;
        return 0;
    }
    pr_info("[aimbot_kpm] aob: pattern length = %d\n", plen);

    tgid_off = (unsigned long)(long)task_struct_offset.tgid_offset;
    tgid = *(int *)((unsigned long)(uintptr_t)tsk + tgid_off);

    for (;;) {
        int n = read_proc_chunk(tgid, "maps", &pos, maps_chunk, CFG_MAPS_CHUNK);
        if (n <= 0) break;

        int total = partial_len + n;
        char *work = maps_chunk;
        int work_len = n;

        if (partial_len > 0) {
            if (total > (int)sizeof(s_combined) - 1) total = (int)sizeof(s_combined) - 1;
            int copy_prev = partial_len;
            if (copy_prev > total) copy_prev = total;
            for (int i = 0; i < copy_prev; i++) s_combined[i] = partial[i];
            int copy_new = total - copy_prev;
            if (copy_new > n) copy_new = n;
            for (int i = 0; i < copy_new; i++) s_combined[copy_prev + i] = maps_chunk[i];
            s_combined[total] = '\0';
            work = s_combined;
            work_len = total;
        } else {
            maps_chunk[n] = '\0';
        }

        char *cur = work;
        char *end = work + work_len;
        int saw_newline = 0;

        while (cur < end) {
            char *nl = cur;
            while (nl < end && *nl != '\n') nl++;
            if (nl >= end) {
                int remain = (int)(end - cur);
                if (remain > (int)sizeof(s_partial) - 1) remain = (int)sizeof(s_partial) - 1;
                for (int i = 0; i < remain; i++) partial[i] = cur[i];
                partial_len = remain;
                saw_newline = 0;
                break;
            }
            *nl = '\0';
            saw_newline = 1;

            const char *dash = NULL;
            const char *sp = NULL;
            for (const char *q = cur; *q; q++) {
                if (*q == '-' && !dash) dash = q;
                else if (*q == ' ' && !sp) { sp = q; break; }
            }

            if (dash && sp && dash > cur && dash < sp) {
                u64 start = parse_hex(cur, NULL);
                u64 end_addr = parse_hex(dash + 1, NULL);
                const char *perms = sp + 1;
                int readable = (perms[0] == 'r');
                u64 size = (end_addr > start) ? (end_addr - start) : 0;

                if (readable && size >= (u64)plen && size <= CFG_MAX_REGION_SIZE
                    && start < USER_32BIT_ADDR_LIMIT) {

                    regions_scanned++;
                    total_bytes += size;

                    u64 off = start;
                    while (off < end_addr && found_count < max_results) {
                        int chunk = (end_addr - off > (u64)CFG_AOB_CHUNK)
                                    ? CFG_AOB_CHUNK : (int)(end_addr - off);
                        int got = vm_rw(tsk, (unsigned long)off, scan_buf, chunk, 0);
                        if (got != chunk) {
                            off += (u64)chunk;
                            continue;
                        }
                        for (int i = 0; i + plen <= chunk; i++) {
                            int match = 1;
                            for (int j = 0; j < plen; j++) {
                                if (mask[j] && scan_buf[i + j] != pat[j]) {
                                    match = 0;
                                    break;
                                }
                            }
                            if (match) {
                                u64 match_addr = off + (u64)i;
                                if (found_count < max_results) {
                                    results[found_count++] = match_addr;
                                    if (found_count == 1) first_found = match_addr;
                                }
                                i += plen - 1;
                            }
                        }
                        off += (u64)chunk;
                    }
                }
            }

            cur = nl + 1;
        }

        if (!saw_newline) break;
    }

    *nresults = found_count;
    g_scans++;
    g_matches += (unsigned int)found_count;
    pr_info("[aimbot_kpm] aob: scanned %d regions (%llu MB), %d match(es)\n",
            regions_scanned, (u64)(total_bytes >> 20), found_count);
    if (found_count > 0)
        pr_info("[aimbot_kpm] aob: first match = 0x%llx\n", (u64)first_found);
    return first_found;
}

/* ======================= PATCH ======================= */
static int do_v7a_patch(void)
{
    int tgid = g_game_tgid;
    struct task_struct *tsk;
    u64 results[MAX_MATCHES];
    int nresults = 0;
    int patched = 0;

    if (tgid <= 0) {
        pr_info("[aimbot_kpm] patch: no game tgid\n");
        return 0;
    }
    tsk = find_task_by_tgid(tgid);
    if (!tsk) {
        pr_warn("[aimbot_kpm] patch: task not found for tgid=%d\n", tgid);
        g_last_err = -ESRCH;
        return 0;
    }

    aob_scan_streamed(tsk, V7A_PATTERN, (int)MAX_MATCHES, results, &nresults);
    if (nresults == 0) {
        pr_info("[aimbot_kpm] patch: no match, will retry\n");
        return 0;
    }

    for (int i = 0; i < nresults; i++) {
        u64 addr = results[i];
        u64 read_addr  = apply_offset(addr, READ_OFFSET);
        u64 write_addr = apply_offset(addr, WRITE_OFFSET);
        int value = 0;
        int write_val;
        int verify = 0;

        if (!read_addr || !write_addr) {
            pr_warn("[aimbot_kpm] patch[%d]: bad offset addr\n", i);
            continue;
        }
        if (write_addr >= USER_32BIT_ADDR_LIMIT) {
            pr_warn("[aimbot_kpm] patch[%d]: write addr out of 32-bit range\n", i);
            continue;
        }

        if (vm_rw(tsk, (unsigned long)read_addr, &value, 4, 0) != 4) {
            pr_warn("[aimbot_kpm] patch[%d]: read 0x%llx failed\n", i, read_addr);
            g_last_err = -EIO;
            continue;
        }

        write_val = value;

        if (vm_rw(tsk, (unsigned long)write_addr, &write_val, 4, 1) != 4) {
            pr_warn("[aimbot_kpm] patch[%d]: write 0x%llx failed\n", i, write_addr);
            g_last_err = -EIO;
            continue;
        }

        if (vm_rw(tsk, (unsigned long)write_addr, &verify, 4, 0) != 4) {
            pr_warn("[aimbot_kpm] patch[%d]: verify read failed\n", i);
            continue;
        }
        if (verify == write_val) {
            pr_info("[aimbot_kpm] patch[%d]: OK base=0x%llx val=0x%x\n",
                    i, addr, (unsigned int)write_val);
            patched++;
        } else {
            pr_warn("[aimbot_kpm] patch[%d]: verify mismatch (want 0x%x got 0x%x)\n",
                    i, (unsigned int)write_val, (unsigned int)verify);
        }
    }
    g_patched += (unsigned int)patched;
    pr_info("[aimbot_kpm] patch: %d/%d patched\n", patched, nresults);
    return (patched > 0);
}

/* ======================= WATCHDOG ======================= */
static int game_watchdog(void *data)
{
    int last_tgid = 0;
    int detected_ticks = 0;
    int rescan_ticks = 0;
    (void)data;

    while (!g_stop && !(f_kthread_should_stop && f_kthread_should_stop())) {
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
            if ((unsigned long)detected_ticks * CFG_WATCH_INTERVAL_MS >= CFG_PATCH_DELAY_MS) {
                rescan_ticks++;
                if (rescan_ticks == 1 ||
                    (unsigned int)rescan_ticks % (CFG_RESCAN_INTERVAL_MS / CFG_WATCH_INTERVAL_MS) == 0U) {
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

/* ======================= CTL0 ======================= */
static long aimbot_ctl0(const char *args, char *__user out_msg, int outlen)
{
    char buf[256];
    int n;
    int copy;

    (void)args;
    if (!out_msg || outlen <= 0) return 0;

    n = snprintf(buf, sizeof(buf),
        "state=%s tgid=%d scans=%u matches=%u patched=%u last_err=%d plus=%d",
        g_patch_done ? "patched" : (g_game_tgid ? "ready" : "idle"),
        g_game_tgid, g_scans, g_matches, g_patched, g_last_err, OFFSET_USE_PLUS);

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

    g_offsets_logged = 0;
    pr_info("[aimbot_kpm] init (v1.5.0 normal-plus)\n");

    g_init_task = (struct task_struct *)resolve_sym("init_task");
    if (!g_init_task) g_init_task = (struct task_struct *)resolve_sym("__init_task");
    SYM_RESOLVE(f_access_process_vm, "access_process_vm");
    SYM_RESOLVE(f_kthread_create_on_node, "kthread_create_on_node");
    SYM_RESOLVE(f_wake_up_process, "wake_up_process");
    SYM_RESOLVE(f_kthread_stop, "kthread_stop");
    SYM_RESOLVE(f_kthread_should_stop, "kthread_should_stop");
    SYM_RESOLVE(f_msleep, "msleep");
    SYM_RESOLVE(f_filp_open, "filp_open");
    SYM_RESOLVE(f_kernel_read, "kernel_read");
    SYM_RESOLVE(f_filp_close, "filp_close");

    if (!g_init_task || !f_access_process_vm ||
        !f_kthread_create_on_node || !f_wake_up_process || !f_kthread_stop ||
        !f_msleep || !f_filp_open || !f_kernel_read || !f_filp_close) {
        pr_err("[aimbot_kpm] required symbols missing\n");
        return -EINVAL;
    }

    log_offsets_once();
    if (!offsets_valid()) {
        pr_err("[aimbot_kpm] task_struct_offset invalid; aborting\n");
        return -EINVAL;
    }

    g_stop = 0;
    g_patch_done = 0;
    g_game_tgid = 0;
    g_scans = 0;
    g_matches = 0;
    g_patched = 0;
    g_last_err = 0;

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
    g_patch_done = 0;
    g_game_tgid = 0;
    g_scans = 0;
    g_matches = 0;
    g_patched = 0;
    g_last_err = 0;
    pr_info("[aimbot_kpm] unloaded\n");
    return 0;
}

KPM_INIT(aimbot_init);
KPM_CTL0(aimbot_ctl0);
KPM_EXIT(aimbot_exit);
