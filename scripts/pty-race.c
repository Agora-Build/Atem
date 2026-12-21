#define _GNU_SOURCE
/* TEMPORARY (PTY exhaustion diagnosis): tries to make macOS fail an open of
 * /dev/ptmx far below kern.tty.ptmx_max (see scripts/pty-race.py for the
 * XNU path). The machine's PTY count is held at a level just below a
 * multiple of 16 while two threads hand one PTY back and forth: the holder
 * closes it as the other opens one, released together by a spin barrier.
 *
 * usage: pty-race HANDOFFS_PER_LEVEL TOP_LEVEL
 */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <time.h>
#include <unistd.h>
#ifdef __APPLE__
#include <util.h>
#else
#include <pty.h>
#endif

static long long now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000000000LL + ts.tv_nsec;
}

/* The closer waits this long after the barrier (0..MAX_DELAY_NS, varied),
 * so its free lands at every point of the opener's open. */
#define MAX_DELAY_NS 40000

static int machine_ptys(void) {
    FILE *nr = fopen("/proc/sys/kernel/pty/nr", "r");
    if (nr) {
        int n = -1;
        if (fscanf(nr, "%d", &n) != 1) n = -1;
        fclose(nr);
        return n;
    }
    DIR *dev = opendir("/dev");
    if (!dev) return -1;
    int n = 0;
    struct dirent *e;
    while ((e = readdir(dev))) {
        const char *name = e->d_name;
        if (strncmp(name, "ttys", 4) != 0 || !name[4]) continue;
        int digits = 1;
        for (const char *c = name + 4; *c; c++)
            if (*c < '0' || *c > '9') digits = 0;
        n += digits;
    }
    closedir(dev);
    return n;
}

static int open_master(void) {
    int fd = posix_openpt(O_RDWR | O_NOCTTY);
    if (fd < 0) return -errno;
    if (grantpt(fd) || unlockpt(fd)) {
        int e = errno;
        close(fd);
        return -e;
    }
    return fd;
}

static atomic_int arrived;
static int rounds;
static int held[2] = {-1, -1};
static long enxio, other_fail, handoffs;

/* A spin barrier for two: both leave within a few hundred ns. `k` counts
 * this thread's calls. */
static void barrier(int *k) {
    int target = 2 * (++*k);
    atomic_fetch_add(&arrived, 1);
    while (atomic_load(&arrived) < target) {
    }
}

static void *swapper(void *arg) {
    int me = (int)(long)arg;
    int k = 0;
    unsigned seed = 12345u + (unsigned)me;
    for (int r = 0; r < rounds; r++) {
        barrier(&k);
        int closer = r % 2;
        if (closer == me) {
            long long until = now_ns() + rand_r(&seed) % MAX_DELAY_NS;
            while (now_ns() < until) {
            }
            if (held[me] >= 0) {
                close(held[me]);
                held[me] = -1;
            }
        } else {
            int fd = open_master();
            if (fd >= 0) {
                held[me] = fd;
            } else if (fd == -ENXIO) {
                __atomic_fetch_add(&enxio, 1, __ATOMIC_SEQ_CST);
            } else {
                __atomic_fetch_add(&other_fail, 1, __ATOMIC_SEQ_CST);
            }
        }
        if (me == 0) __atomic_fetch_add(&handoffs, 1, __ATOMIC_SEQ_CST);
        /* Let both finish this round before the next. */
        barrier(&k);
    }
    return NULL;
}

/* Churn: threads open full pairs (openpty(3)) and close them at random,
 * unsynchronized, each holding up to 8. Counts failures by errno. */
static atomic_long churn_opened;
static long churn_fail[128];
static int churn_seconds;

static void *churner(void *arg) {
    unsigned seed = 777u + (unsigned)(long)arg;
    int m[8], sl[8], n = 0;
    long long end = now_ns() + (long long)churn_seconds * 1000000000LL;
    while (now_ns() < end) {
        if (n > 0 && (n == 8 || rand_r(&seed) % 2)) {
            int i = rand_r(&seed) % n;
            close(sl[i]);
            close(m[i]);
            m[i] = m[n - 1];
            sl[i] = sl[n - 1];
            n--;
        } else {
            int master, slave;
            if (openpty(&master, &slave, NULL, NULL, NULL) == 0) {
                m[n] = master;
                sl[n] = slave;
                n++;
                atomic_fetch_add(&churn_opened, 1);
            } else {
                int e = errno < 128 ? errno : 0;
                __atomic_fetch_add(&churn_fail[e], 1, __ATOMIC_SEQ_CST);
            }
        }
    }
    for (int i = 0; i < n; i++) {
        close(sl[i]);
        close(m[i]);
    }
    return NULL;
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "churn") == 0) {
        int threads = argc > 2 ? atoi(argv[2]) : 8;
        churn_seconds = argc > 3 ? atoi(argv[3]) : 30;
        pthread_t t[64];
        for (int i = 0; i < threads && i < 64; i++) pthread_create(&t[i], NULL, churner, (void *)(long)i);
        for (int i = 0; i < threads && i < 64; i++) pthread_join(t[i], NULL);
        printf("[pty-race-c] churn: %d threads, %d s: %ld PTYs opened", threads, churn_seconds,
               (long)atomic_load(&churn_opened));
        for (int e = 0; e < 128; e++)
            if (churn_fail[e]) printf(", %s: %ld", strerror(e), churn_fail[e]);
        printf(" (machine PTYs now %d)\n", machine_ptys());
        return 0;
    }
    rounds = argc > 1 ? atoi(argv[1]) : 2000;
    int top = argc > 2 ? atoi(argv[2]) : 400;
    struct rlimit rl;
    getrlimit(RLIMIT_NOFILE, &rl);
    rl.rlim_cur = rl.rlim_max < 4096 ? rl.rlim_max : 4096;
    setrlimit(RLIMIT_NOFILE, &rl);
    int base[1024];
    int nbase = 0;
    int levels = 0;
    for (int level = 16; level <= top; level += 16) {
        while (machine_ptys() < level - 1 && nbase < 1024) {
            int fd = open_master();
            if (fd < 0) {
                fprintf(stderr, "[pty-race-c] open failed at %d: %s\n", machine_ptys(), strerror(-fd));
                goto done;
            }
            base[nbase++] = fd;
        }
        if (machine_ptys() != level - 1) continue;
        /* Swapper 1 starts holding (the closer of round 0 is swapper 0,
         * so swapper 0 holds first). */
        held[0] = open_master();
        held[1] = -1;
        atomic_store(&arrived, 0);
        pthread_t t[2];
        pthread_create(&t[0], NULL, swapper, (void *)0L);
        pthread_create(&t[1], NULL, swapper, (void *)1L);
        pthread_join(t[0], NULL);
        pthread_join(t[1], NULL);
        for (int i = 0; i < 2; i++)
            if (held[i] >= 0) close(held[i]);
        levels++;
    }
done:
    for (int i = 0; i < nbase; i++) close(base[i]);
    printf("[pty-race-c] %d levels, %ld handoffs: ENXIO %ld, other failures %ld (machine PTYs now %d)\n",
           levels, handoffs, enxio, other_fail, machine_ptys());
    return 0;
}
