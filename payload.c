/*
 * payload.c - Freestanding ARM64 PIC executor injected by the APatch KPM.
 *
 * Executes batched IL2CPP calls requested by kernel/main.c inside the game's
 * own address space, on the game's own main thread. No libc dependency.
 * All aimbot logic (target selection, FOV, rotation) stays in kernel/main.c.
 *
 * IMPORTANT DESIGN NOTES (post-fix):
 *  - This file must contain NO static/global mutable data. The kernel maps
 *    the payload page as PROT_READ|PROT_EXEC, so any EL0 write to a static
 *    variable would SIGSEGV. All state is passed through kpm_ctx_t *ctx or
 *    kept in stack-local structs (il2cpp_api_t).
 *  - payload_entry is a NAKED asm trampoline: it is entered via a kernel
 *    pt_regs->pc redirect (no `bl`, no return address in x30). It must save
 *    the caller's x29/x30, run payload_exec, then restore x29/x30 and jump
 *    back to ctx->orig_pc with x0 = ctx->orig_x0. A normal C function here
 *    would leave sp/x29/x30 unbalanced and crash the game thread.
 *  - I-cache flush is done ONCE by the kernel after writing the payload page
 *    (flush_icache_user_range / dc cvau+ic ivau in EL1), NOT per call here.
 */
#include "kpm_abi.h"

typedef unsigned short u16;

typedef struct { float x, y, z; } Vec3;
typedef struct { float x, y, z, w; } Quat;
typedef struct { Vec3 m_Center; Vec3 m_Extents; } Bounds;

/* ==================== freestanding helpers ==================== */
static int str_eq(const char *a, const char *b)
{
	while (*a && *b) { if (*a != *b) return 0; a++; b++; }
	return *a == *b;
}

static int str_contains(const char *hay, const char *needle, int maxlen)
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

static char *find_newline(char *s)
{
	while (*s && *s != '\n') s++;
	return *s ? s : 0;
}

/* freestanding memset — libc not available under -nostdinc */
static void memzero(void *p, u32 n)
{
	u8 *b = (u8 *)p;
	while (n--) *b++ = 0;
}

static long sc6(long nr, long a0, long a1, long a2, long a3, long a4, long a5)
{
	register long x8 __asm__("x8") = nr;
	register long x0 __asm__("x0") = a0;
	register long x1 __asm__("x1") = a1;
	register long x2 __asm__("x2") = a2;
	register long x3 __asm__("x3") = a3;
	register long x4 __asm__("x4") = a4;
	register long x5 __asm__("x5") = a5;
	__asm__ volatile("svc #0"
		: "+r"(x0)
		: "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
		: "memory");
	return x0;
}

#define NR_READ   63
#define NR_OPENAT 56
#define NR_CLOSE  57
#define AT_FDCWD  (-100)

static u64 lib_base_from_maps(const char *libname)
{
	char buf[4096];
	long fd = sc6(NR_OPENAT, AT_FDCWD, (long)"/proc/self/maps", 0, 0, 0, 0);
	if (fd < 0) return 0;
	u64 found = 0;
	int leftover = 0;
	for (;;) {
		long n = sc6(NR_READ, fd, (long)(buf + leftover),
			     (long)(sizeof(buf) - (u32)leftover - 1), 0, 0, 0);
		if (n <= 0) break;
		int total = leftover + (int)n;
		buf[total] = '\0';
		char *line = buf, *end;
		while ((end = find_newline(line)) != 0) {
			*end = '\0';
			if (str_contains(line, libname, 512)) {
				found = parse_hex(line);
				break;
			}
			line = end + 1;
		}
		if (found) break;
		leftover = (int)(buf + total - line);
		if (leftover > 0)
			for (int i = 0; i < leftover; i++) buf[i] = line[i];
		if (n < (long)(sizeof(buf) - (u32)leftover - 1)) break;
	}
	sc6(NR_CLOSE, fd, 0, 0, 0, 0, 0);
	return found;
}

/* ==================== ELF64 dynamic symbol lookup ==================== */
#define DT_NULL      0
#define DT_HASH      4
#define DT_STRTAB    5
#define DT_SYMTAB    6
#define DT_STRSZ     10
#define DT_SYMENT    11
#define DT_GNU_HASH  0x6ffffef5ULL

typedef struct { u64 d_tag, d_val; } Elf64_Dyn;
typedef struct {
	u32 st_name; u8 st_info, st_other; u16 st_shndx; u64 st_value, st_size;
} Elf64_Sym;

static u64 elf_sym(u64 base, const char *name)
{
	if (!base) return 0;
	u64 phoff = *(u32 *)(base + 0x20);
	u16 phentsize = *(u16 *)(base + 0x36);
	u16 phnum = *(u16 *)(base + 0x38);
	u64 dyn = 0, strtab = 0, symtab = 0, hash = 0, gnu_hash = 0;
	u64 strsz = 0, syment = sizeof(Elf64_Sym);

	for (u16 i = 0; i < phnum; i++) {
		u64 ph = base + phoff + (u64)i * phentsize;
		if (*(u32 *)ph != 2 /* PT_DYNAMIC */) continue;
		u64 p_vaddr = *(u64 *)(ph + 0x10);
		u64 p_filesz = *(u64 *)(ph + 0x20);
		dyn = base + p_vaddr;
		for (u64 j = 0; j < p_filesz / sizeof(Elf64_Dyn); j++) {
			Elf64_Dyn *d = (Elf64_Dyn *)(dyn + j * sizeof(Elf64_Dyn));
			if (d->d_tag == DT_NULL) break;
			switch (d->d_tag) {
			case DT_HASH:     hash = d->d_val; break;
			case DT_GNU_HASH: gnu_hash = d->d_val; break;
			case DT_STRTAB:   strtab = d->d_val; break;
			case DT_SYMTAB:   symtab = d->d_val; break;
			case DT_STRSZ:    strsz = d->d_val; break;
			case DT_SYMENT:   syment = d->d_val; break;
			}
		}
		break;
	}
	if (!symtab || !strtab || !syment) return 0;

	u32 nsyms = 0;
	if (hash) {
		nsyms = ((u32 *)hash)[1];
	} else if (gnu_hash) {
		u32 nbuckets = *(u32 *)gnu_hash;
		u32 symoffset = *(u32 *)(gnu_hash + 4);
		u32 bloom_size = *(u32 *)(gnu_hash + 8);
		u64 buckets = gnu_hash + 16 + (u64)bloom_size * 8;
		u64 chains = buckets + (u64)nbuckets * 4;
		u32 max_idx = symoffset;
		for (u32 b = 0; b < nbuckets; b++) {
			u32 s = *(u32 *)(buckets + b * 4);
			if (s < symoffset) continue;
			u32 c = s - symoffset;
			while (!(*(u32 *)(chains + c * 4) & 1)) c++;
			if (s + c + 1 > max_idx) max_idx = s + c + 1;
		}
		nsyms = max_idx;
	}
	if (!nsyms || nsyms > 200000) return 0;

	for (u32 i = 1; i < nsyms; i++) {
		Elf64_Sym *s = (Elf64_Sym *)(symtab + (u64)i * syment);
		if (!s->st_value || s->st_name >= strsz) continue;
		if (str_eq((const char *)(strtab + s->st_name), name)) return s->st_value;
	}
	return 0;
}

/* ==================== IL2CPP exports ==================== */
typedef void *(*fn_domain_get)(void);
typedef void *(*fn_domain_get_assemblies)(void *, void *);
typedef void *(*fn_assembly_get_image)(void *);
typedef void *(*fn_class_from_name)(void *, const char *, const char *);
typedef void *(*fn_class_get_type)(void *);
typedef void *(*fn_type_get_object)(void *);
typedef u32 (*fn_array_length)(void *);
typedef void *(*fn_array_get_element)(void *, u32);
typedef void *(*fn_thread_attach)(void *);

/*
 * CHANGED: all formerly-static globals now live in this stack-local struct.
 * Nothing here is mutable static storage -> nothing lands in .bss.
 */
typedef struct {
	fn_domain_get           domain_get;
	fn_domain_get_assemblies domain_get_assemblies;
	fn_assembly_get_image   assembly_get_image;
	fn_class_from_name      class_from_name;
	fn_class_get_type       class_get_type;
	fn_type_get_object      type_get_object;
	fn_array_length         array_length;
	fn_array_get_element    array_get_element;
	void                   *player_type;   /* UnityEngine.Object* of Player type */
} il2cpp_api_t;

/*
 * Resolve the IL2CPP exports and locate UnityEngine.Object* for
 * COW.GamePlay.Player. All state is written into *api (stack-local).
 * Returns 1 on success, 0 on failure.
 */
static int init_il2cpp(u64 base, il2cpp_api_t *api)
{
	memzero(api, sizeof(*api));
	if (!base) return 0;

	api->domain_get           = (fn_domain_get)elf_sym(base, "il2cpp_domain_get");
	api->domain_get_assemblies= (fn_domain_get_assemblies)elf_sym(base, "il2cpp_domain_get_assemblies");
	api->assembly_get_image   = (fn_assembly_get_image)elf_sym(base, "il2cpp_assembly_get_image");
	api->class_from_name      = (fn_class_from_name)elf_sym(base, "il2cpp_class_from_name");
	api->class_get_type       = (fn_class_get_type)elf_sym(base, "il2cpp_class_get_type");
	api->type_get_object      = (fn_type_get_object)elf_sym(base, "il2cpp_type_get_object");
	api->array_length         = (fn_array_length)elf_sym(base, "il2cpp_array_length");
	api->array_get_element    = (fn_array_get_element)elf_sym(base, "il2cpp_array_get_element");

	fn_thread_attach attach = (fn_thread_attach)elf_sym(base, "il2cpp_thread_attach");
	if (!api->domain_get || !attach || !api->class_from_name) return 0;

	attach(api->domain_get());
	if (!api->domain_get_assemblies || !api->assembly_get_image ||
	    !api->class_get_type || !api->type_get_object) return 0;

	u64 sz = 0;
	void *domain = api->domain_get();
	void **assemblies = (void **)api->domain_get_assemblies(domain, &sz);
	if (!assemblies) return 0;
	for (u64 i = 0; i < sz; i++) {
		void *img = api->assembly_get_image(assemblies[i]);
		if (!img) continue;
		void *klass = api->class_from_name(img, "COW.GamePlay", "Player");
		if (klass) {
			api->player_type = api->type_get_object(api->class_get_type(klass));
			break;
		}
	}
	return api->player_type != 0;
}

/* ==================== exact ARM64 IL2CPP RVA signatures ==================== */
typedef void *(*f_ptr0)(void);
typedef void *(*f_ptr1)(void *);
typedef int (*f_int1)(void *);
typedef int (*f_int0)(void);
typedef int (*f_bool1)(void *);
typedef int (*f_bool2)(void *, void *);
typedef Bounds (*f_bounds)(void *);
typedef Vec3 (*f_vec3_1)(void *);
typedef Vec3 (*f_vec3_vec3)(void *, Vec3);
typedef Quat (*f_quat_1)(void *);
typedef void (*f_set_aim)(void *, Quat, int);

/* CHANGED: FN now takes an explicit `base` local instead of a global. */
#define FN(base, rva, type) ((type)((base) + (rva)))

/* ==================== batched operations ==================== */
/* CHANGED: takes `api` and `base` explicitly. */
static void batch_get_camera(kpm_ctx_t *ctx, const il2cpp_api_t *api, u64 base)
{
	void *local = FN(base, RVA_CURRENT_LOCAL_PLAYER, f_ptr0)();
	void *cam   = FN(base, RVA_CAMERA_GET_MAIN, f_ptr0)();
	ctx->local_player = (u64)local;
	ctx->camera = (u64)cam;
	if (local) {
		Vec3 o = FN(base, RVA_GET_AIM_START_POSITION, f_vec3_1)(local);
		Quat q = FN(base, RVA_GET_AIM_ROTATION, f_quat_1)(local);
		ctx->aim_origin[0] = o.x; ctx->aim_origin[1] = o.y; ctx->aim_origin[2] = o.z;
		ctx->cur_aim_quat[0] = q.x; ctx->cur_aim_quat[1] = q.y;
		ctx->cur_aim_quat[2] = q.z; ctx->cur_aim_quat[3] = q.w;
	}
	if (cam) {
		void *tf = FN(base, RVA_COMPONENT_GET_TRANSFORM, f_ptr1)(cam);
		if (tf) {
			Vec3 p = FN(base, RVA_TRANSFORM_GET_POSITION, f_vec3_1)(tf);
			ctx->cam_pos[0] = p.x; ctx->cam_pos[1] = p.y; ctx->cam_pos[2] = p.z;
		}
	}
	ctx->screen_w = (u32)FN(base, RVA_SCREEN_GET_WIDTH, f_int0)();
	ctx->screen_h = (u32)FN(base, RVA_SCREEN_GET_HEIGHT, f_int0)();
}

/*
 * CHANGED: takes `api` and `base`. Also adds `if (!local) return 0;`
 * guard so a NULL local player never enters the candidate loop.
 */
static u32 scan_players(kpm_ctx_t *ctx, const il2cpp_api_t *api, u64 base,
                        u64 local, float min_hp, int use_head_collider)
{
	if (!local) return 0;

	void *arr = FN(base, RVA_FIND_OBJECTS_OF_TYPE, f_ptr1)(api->player_type);
	if (!arr) return 0;
	u32 n = api->array_length ? api->array_length(arr)
	                          : *(u32 *)((u64)arr + 0x18);
	kpm_candidate_t *out = (kpm_candidate_t *)ctx->results_user;
	if (!out) return 0;
	u32 count = 0;
	for (u32 i = 0; i < n && count < KPM_MAX_CANDIDATES; i++) {
		void *slot = api->array_get_element ? api->array_get_element(arr, i)
			: (void *)((u64)arr + 0x20 + (u64)i * 8);
		void *p = slot ? *(void **)slot : 0;
		if (!p || (u64)p == local) continue;
		if (FN(base, RVA_GET_IS_REALLY_DEAD, f_bool1)(p)) continue;
		int hp = FN(base, RVA_GET_CUR_HP, f_int1)(p);
		if (hp < min_hp) continue;
		if (FN(base, RVA_IS_SAME_TEAM, f_bool2)((void *)local, p)) continue;
		if (FN(base, RVA_IS_LOCAL_TEAMMATE, f_bool1)(p)) continue;
		if (!FN(base, RVA_PLAYER_IS_VISIBLE, f_bool1)(p)) continue;

		Vec3 head;
		u32 flags = 0;
		void *col = use_head_collider
			? FN(base, RVA_GET_HEAD_COLLIDER, f_ptr1)(p) : 0;
		if (col) {
			Bounds b = FN(base, RVA_COLLIDER_GET_BOUNDS, f_bounds)(col);
			head = b.m_Center;
			flags |= 1;
		} else {
			void *tf = FN(base, RVA_GET_HEAD_BONE_TRANSFORM, f_ptr1)(p);
			if (!tf) continue;
			head = FN(base, RVA_TRANSFORM_GET_POSITION, f_vec3_1)(tf);
		}
		kpm_candidate_t *c = &out[count++];
		c->player = (u64)p;
		c->hx = head.x; c->hy = head.y; c->hz = head.z;
		c->sx = 0; c->sy = 0; c->sz = 0;
		c->hp = hp;
		c->team = FN(base, RVA_GET_TEAM_INDEX, f_int1)(p);
		c->flags = flags;
	}
	return count;
}

/* CHANGED: takes `base`. */
static void project_candidates(kpm_ctx_t *ctx, u64 base)
{
	kpm_candidate_t *out = (kpm_candidate_t *)ctx->results_user;
	if (!out || !ctx->camera || !ctx->candidate_count) return;
	for (u32 i = 0; i < ctx->candidate_count && i < KPM_MAX_CANDIDATES; i++) {
		Vec3 w = {out[i].hx, out[i].hy, out[i].hz};
		Vec3 s = FN(base, RVA_CAMERA_WORLD_TO_SCREEN, f_vec3_vec3)(
			(void *)ctx->camera, w);
		out[i].sx = s.x; out[i].sy = s.y; out[i].sz = s.z;
	}
}

/*
 * CHANGED: payload_exec is no longer `static` (the naked asm trampoline
 * below calls it via `bl payload_exec`), and it now sets ack_magic at the
 * end (previously payload_entry did).
 */
__attribute__((noinline))
void payload_exec(kpm_ctx_t *ctx)
{
	u64 base = ctx->base;
	if (!base) { ctx->err = 1; goto done; }

	{
		il2cpp_api_t api;
		switch (ctx->op) {
		case OP_GET_LIB_BASE:
			ctx->ret_u64 = lib_base_from_maps("libil2cpp.so");
			break;
		case OP_BATCH_GET_CAMERA:
			if (!init_il2cpp(base, &api)) { ctx->err = 2; break; }
			batch_get_camera(ctx, &api, base);
			break;
		case OP_SCAN_PLAYERS:
			if (!init_il2cpp(base, &api)) { ctx->err = 2; break; }
			ctx->candidate_count = scan_players(ctx, &api, base, ctx->a0,
			                                    (float)ctx->f0, ctx->b0 != 0);
			ctx->ret_u64 = ctx->candidate_count;
			break;
		case OP_PROJECT_CANDIDATES:
			if (!init_il2cpp(base, &api)) { ctx->err = 2; break; }
			project_candidates(ctx, base);
			break;
		case OP_SET_AIM_ROTATION: {
			Quat q = {ctx->aim_quat[0], ctx->aim_quat[1],
			          ctx->aim_quat[2], ctx->aim_quat[3]};
			/* CHANGED: b1 (not b0) is the SetAimRotation bool now. */
			FN(base, RVA_SET_AIM_ROTATION, f_set_aim)(
				(void *)ctx->a0, q, ctx->b1 != 0);
			break;
		}
		case OP_CURRENT_LOCAL_PLAYER:
			if (!init_il2cpp(base, &api)) { ctx->err = 2; break; }
			ctx->ret_u64 = (u64)FN(base, RVA_CURRENT_LOCAL_PLAYER, f_ptr0)();
			break;
		case OP_WORLD_TO_SCREEN: {
			if (!init_il2cpp(base, &api)) { ctx->err = 2; break; }
			Vec3 w = {ctx->f0, ctx->f1, ctx->f2};
			Vec3 s = FN(base, RVA_CAMERA_WORLD_TO_SCREEN, f_vec3_vec3)(
				(void *)ctx->a0, w);
			ctx->f0 = s.x; ctx->f1 = s.y; ctx->f2 = s.z;
			break;
		}
		default:
			ctx->err = 99;
			break;
		}
	}

done:
	/* Publish result: clear req, set ack. Kernel polls ack_magic. */
	ctx->req_magic = 0;
	ctx->ack_magic = KPM_ACK_MAGIC;
}

/*
 * CHANGED: naked asm trampoline.
 *
 * Entered via kernel pt_regs->pc redirect with x0 = kpm_ctx_t* (user addr).
 * There is NO return address in x30 (this is not a `bl` target), so we must
 * NOT use a normal C prologue/epilogue pair. We:
 *   1. save the game thread's x29/x30 on its stack,
 *   2. save ctx pointer,
 *   3. call payload_exec(ctx),
 *   4. reload ctx, orig_x0, orig_pc,
 *   5. restore the game thread's x29/x30 (sp balanced),
 *   6. jump to orig_pc with x0 = orig_x0.
 *
 * Offsets (from kpm_abi.h):
 *   ctx->orig_pc @ 0xa0, ctx->orig_x0 @ 0xa8
 */
__attribute__((naked, section(".text.entry")))
void payload_entry(void)
{
	__asm__ volatile(
		"stp x29, x30, [sp, #-16]!\n"  /* save game x29/x30 */
		"mov x29, sp\n"
		"str x0, [sp, #-16]!\n"         /* save ctx* */
		"bl payload_exec\n"             /* payload_exec(ctx) — x0 still ctx */
		"ldr x0, [sp], #16\n"           /* reload ctx* */
		"ldr x9, [x0, #0xa8]\n"         /* orig_x0 */
		"ldr x10, [x0, #0xa0]\n"        /* orig_pc */
		"ldp x29, x30, [sp], #16\n"     /* restore game x29/x30, sp balanced */
		"mov x0, x9\n"
		"br x10\n"
	);
}
