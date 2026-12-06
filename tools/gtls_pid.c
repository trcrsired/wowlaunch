// gtls_pid - capture gnutls plaintext per process.
//
// Wine's secur32 resolves gnutls_record_send/recv through dlsym(), so a plain
// PLT interposer never sees them.  Override dlsym like gtlscap does, but write
// to a per-pid file opened with O_APPEND (no truncation races between the many
// Wine processes that preload this library).
//
//   gcc -shared -fPIC -O2 -o gtls_pid.so gtls_pid.c -ldl
//   GTLS_DIR=/tmp/opencode/xxx LD_PRELOAD=.../gtls_pid.so wine ...

#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <pthread.h>

static void *gnutls_handle;
static ssize_t (*real_send)(void *, const void *, size_t);
static ssize_t (*real_recv)(void *, void *, size_t);
static void *(*real_dlsym)(void *, const char *);
static int logfd = -1;
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;

static void open_log(void)
{
	if (logfd >= 0)
		return;
	char path[512];
	char const *dir = getenv("GTLS_DIR");
	if (!dir || !*dir)
		dir = "/tmp/opencode";
	snprintf(path, sizeof path, "%s/gtls.%d.bin", dir, (int)getpid());
	logfd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0644);
}

static void note(int tag, void const *buf, size_t n)
{
	if (!buf || !n)
		return;
	open_log();
	if (logfd < 0)
		return;
	unsigned char hdr[9];
	hdr[0] = (unsigned char)tag;
	memcpy(hdr + 1, &n, 8);
	pthread_mutex_lock(&lock);
	size_t off = 0;
	while (off < sizeof hdr) {
		ssize_t w = write(logfd, (char const *)hdr + off, sizeof hdr - off);
		if (w <= 0)
			break;
		off += (size_t)w;
	}
	off = 0;
	while (off < n) {
		ssize_t w = write(logfd, (char const *)buf + off, n - off);
		if (w <= 0)
			break;
		off += (size_t)w;
	}
	pthread_mutex_unlock(&lock);
}

static ssize_t wrap_send(void *h, void const *buf, size_t n)
{
	if (!real_send)
		real_send = (ssize_t (*)(void *, const void *, size_t))real_dlsym(gnutls_handle, "gnutls_record_send");
	ssize_t r = real_send ? real_send(h, buf, n) : -1;
	if (r > 0)
		note(1, buf, (size_t)r);
	return r;
}

static ssize_t wrap_recv(void *h, void *buf, size_t n)
{
	if (!real_recv)
		real_recv = (ssize_t (*)(void *, void *, size_t))real_dlsym(gnutls_handle, "gnutls_record_recv");
	ssize_t r = real_recv ? real_recv(h, buf, n) : -1;
	if (r > 0)
		note(2, buf, (size_t)r);
	return r;
}

void *dlsym(void *handle, char const *name)
{
	if (!real_dlsym)
		real_dlsym = (void *(*)(void *, const char *))dlvsym(RTLD_NEXT, "dlsym", "GLIBC_2.2.5");
	if (name) {
		if (!strcmp(name, "gnutls_record_send")) {
			gnutls_handle = handle;
			return (void *)wrap_send;
		}
		if (!strcmp(name, "gnutls_record_recv")) {
			gnutls_handle = handle;
			return (void *)wrap_recv;
		}
	}
	void *r = real_dlsym ? real_dlsym(handle, name) : 0;
	return r;
}
