/* sleeper32: hold the zygote_secondary slot without ever touching ART.
 * Armed over /system/bin/app_process32 (page cache) BEFORE the .z1i4
 * write: init's onrestart chain restarts zygote_secondary when zygote64
 * restarts; unguarded it execs stock app_process32 against the staged
 * AOSP framework.jar -> print_powerlog NoSuchMethodError -> crash loop
 * -> init critical-service recovery (fast eRecovery, seen 10:41). */
struct ts { long sec; long nsec; };
void _start(void)
{
	struct ts t;
	t.sec = 3600;
	t.nsec = 0;
	for (;;)
		__asm__ volatile(
			"mov r7, #162\n\t"
			"mov r0, %0\n\t"
			"mov r1, #0\n\t"
			"svc 0\n\t"
			:: "r" (&t) : "r0", "r1", "r7", "memory");
}
