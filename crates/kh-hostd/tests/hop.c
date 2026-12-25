// hop <uid> <how many> [folder [cgroup.procs]]: programs that start a copy of themselves and end, over and over, so
// that none keeps its number. Says "up", and "gone" when none is left. Those who read the folder's late.txt say "late".
// With a number below zero there are as many, and those that ended stay on the list until they are asked for.
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

static void say(const char *s, int n) {
    if (write(1, s, n) != n) _exit(1);
}

int main(int argc, char **argv) {
    int uid = atoi(argv[1]), count = atoi(argv[2]);
    // The copies come to this process, which stays root and only waits for them, as init does. The kernel clears them away
    // itself, since they end faster than any program could ask for them, and would fill the machine.
    prctl(PR_SET_CHILD_SUBREAPER, 1);
    if (count > 0) {
        signal(SIGCHLD, SIG_IGN);
    } else {
        // Or it leaves some of them on the list, as an account can that is faster than init.
        struct rlimit most = {5000, 5000};
        if (setrlimit(RLIMIT_NPROC, &most)) _exit(1);
        count = -count;
    }
    if (!fork()) {
        if (argc > 4) {
            int g = open(argv[4], O_WRONLY);
            if (g < 0 || write(g, "0", 1) != 1) _exit(1);
        }
        if (argc > 3 && chdir(argv[3])) _exit(1);
        if (setgroups(0, 0) || setgid(uid) || setuid(uid)) _exit(1);
        for (int i = 1; i < count; i++)
            if (!fork()) break;
        for (;;) {
            if (argc > 3 && open("late.txt", O_RDONLY) >= 0) {
                say("late\n", 5);
                _exit(0);
            }
            if (fork() > 0) _exit(0);
        }
    }
    say("up\n", 3);
    while (wait(0) > 0 || errno == EINTR)
        ;
    say("gone\n", 5);
}
