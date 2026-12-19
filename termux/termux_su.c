/*
 * termux_su — minimal su-style client for the PuraRoot temporary root.
 *
 * Connects to the payload's abstract unix socket \0u466 and relays
 * stdio, giving an interactive uid-0 shell inside Termux.
 *
 * Works because policy allows: allow untrusted_app unix_stream_socket
 * untrusted_app { connectto, ... }  (verified on the target device)
 *
 * Build: aarch64-linux-gnu-gcc -static -Os -o termux_su termux_su.c
 * Deploy: push to /sdcard, then from Termux:
 *   cp /sdcard/Download/termux_su ~/bin/su && chmod +x ~/bin/su
 *   su          # during an active root window
 */
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/select.h>
#include <unistd.h>
#include <string.h>

static void die(const char *m)
{
	long n = 0;

	while (m[n])
		n++;
	(void)!write(2, m, (unsigned long)n);
	_exit(1);
}

int main(void)
{
	struct sockaddr_un a;
	char buf[4096];
	int s;

	s = (int)socket(AF_UNIX, SOCK_STREAM, 0);
	if (s < 0)
		die("su: socket failed\n");

	memset(&a, 0, sizeof(a));
	a.sun_family = AF_UNIX;
	a.sun_path[0] = 0;			/* abstract namespace */
	a.sun_path[1] = 'u';
	a.sun_path[2] = '4';
	a.sun_path[3] = '6';
	a.sun_path[4] = '6';
	/* family(2) + NUL + "u466"(4) */
	if (connect(s, (struct sockaddr *)&a, 7) < 0) {
		die("su: no root server - start a root window first "
		    "(patch -> crasher tap -> keep phone on logo)\n");
	}

	/* relay: socket <-> stdio until either side closes */
	for (;;) {
		fd_set rfds;
		int r;

		FD_ZERO(&rfds);
		FD_SET(0, &rfds);
		FD_SET(s, &rfds);
		if (select(s + 1, &rfds, 0, 0, 0) < 0)
			break;
		if (FD_ISSET(0, &rfds)) {
			r = (int)read(0, buf, sizeof(buf));
			if (r <= 0)
				break;
			if (write(s, buf, (unsigned long)r) != r)
				break;
		}
		if (FD_ISSET(s, &rfds)) {
			r = (int)read(s, buf, sizeof(buf));
			if (r <= 0)
				break;
			if (write(1, buf, (unsigned long)r) != r)
				break;
		}
	}
	return 0;
}
