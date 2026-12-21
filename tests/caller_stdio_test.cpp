// caller_stdio_test -- a box left running doesn't hold the CALLER's stdout.
//
// The outer waiter and the pid-1 shepherd are forks of the caller that never
// exec. They used to keep its fds 0-2 (below the close sweep), so a caller
// whose own stdout is a pipe -- `xibe run | harness` -- exited and its reader
// still saw no EOF until the box ended: forever, for a server.
//
// The test points its own fd 1 at a pipe, starts `sleep 3` in a box with
// stdout to /dev/null, puts fd 1 back and closes its write end. EOF on the
// pipe must come at once, while the box is still running.

#include "harness.hpp"

#include <chrono>
#include <string>

#if defined(__linux__)
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

#include "claybin/plan/compile.hpp"
#include "claybin/plan/spawn.hpp"
#include "claybin/policy/profiles.hpp"

using namespace clay;
using namespace clay::test;

int main() {
#if defined(__linux__)
    const auto host = probe_host();
    if (!host.seccomp && host.landlock_abi == 0) return skip("caller_stdio_test");

    auto d = Policy<Draft>{};
    d = std::move(d).ro_bind("/usr", "/usr");
    for (const char* p : {"/lib", "/lib64", "/bin"}) d = std::move(d).bind_try(p, p);
    d = std::move(d).syscall_profile(profiles::compiler());
    auto c = compile(std::move(d).seal(), host);
    CHECK(c.has_value());
    if (!c) return finish("caller_stdio_test");

    int p[2], g[2];
    if (::pipe2(p, O_CLOEXEC) != 0 || ::pipe2(g, O_CLOEXEC) != 0)
        return skip("caller_stdio_test", "pipe");
    std::fflush(stdout);
    const int saved = ::dup(1);
    ::dup2(p[1], 1);   // the caller's stdout is now the pipe (not CLOEXEC)

    const char* argv[] = {"/usr/bin/sleep", "3", nullptr};
    const char* envp[] = {nullptr};
    Command cmd{"/usr/bin/sleep", argv, envp};
    cmd.stdin_fd  = Command::kDevNull;
    cmd.stdout_fd = g[1];   // the guest's output is its own pipe
    cmd.stderr_fd = g[1];
    auto sp = spawn(c->plan, cmd);

    ::dup2(saved, 1);
    ::close(saved);
    ::close(p[1]);
    ::close(g[1]);
    CHECK(sp.has_value());
    if (!sp) return finish("caller_stdio_test");

    const auto t0 = std::chrono::steady_clock::now();
    pollfd pf{p[0], POLLIN, 0};
    const int r = ::poll(&pf, 1, 2000);
    char b;
    const bool eof = r > 0 && ::read(p[0], &b, 1) == 0;
    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - t0).count();
    if (!eof) std::fprintf(stderr, "  no EOF on the caller's stdout pipe after %lld ms\n",
                           static_cast<long long>(ms));
    CHECK(eof);
    ::close(p[0]);
    ::close(g[0]);

    ::kill(sp->pid, SIGKILL);
    int st = 0;
    ::waitpid(sp->pid, &st, 0);
    if (sp->pidfd >= 0) ::close(sp->pidfd);
#endif
    return finish("caller_stdio_test");
}
