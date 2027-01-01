/* clone3 check for tests/droidnative/clone3.sh: prints the result of a raw
 * clone3(NULL, 88) and whether pthread_create gives real threads (same
 * thread group, shared descriptor table). */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef SYS_clone3
#define SYS_clone3 435
#endif

static int fd = -1;
static pthread_barrier_t opened;

static void *worker(void *arg)
{
    int *ok = arg;
    pthread_barrier_wait(&opened);  // the main thread opens fd after the thread exists
    ok[0] = (syscall(SYS_getpid) == getpid());
    ok[1] = (fcntl(fd, F_GETFD) != -1);
    return NULL;
}

int main(void)
{
    int ok[2] = { 0, 0 };
    pthread_t t;
    long r;

    // A real clone3 fails with EFAULT on NULL; ENOSYS means "not there".
    // Anything else would have forked: end the child at once.
    r = syscall(SYS_clone3, NULL, 88);
    if (r == 0)
        _exit(0);
    printf("clone3: %s\n", r < 0 ? strerror(errno) : "forked");

    pthread_barrier_init(&opened, NULL, 2);
    if (pthread_create(&t, NULL, worker, ok) != 0) {
        printf("pthread_create failed\n");
        return 1;
    }
    fd = open("/dev/null", O_RDONLY);
    pthread_barrier_wait(&opened);
    pthread_join(t, NULL);
    printf("thread group %s, fd table %s\n", ok[0] ? "shared" : "SEPARATE",
           ok[1] ? "shared" : "SEPARATE");
    return 0;
}
