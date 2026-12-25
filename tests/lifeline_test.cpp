// lifeline_test -- a box that asked to die with its parent does, when the
// parent is SIGKILLed.
//
// die_with_parent was PR_SET_PDEATHSIG in the guest. The guest's parent is
// claybin's own shepherd, which sits two forks below the supervisor, and
// neither waiter watched upward: kill -9 the supervisor and its boxes ran on,
// reparented to init. Measured with the embedder's shipped posture, with and
// without namespaces.
//
// The test is a supervisor it can kill: a forked child that spawns
// `sleep 60` in a box and then waits. The box's stdout is a pipe whose read
// end stays here, so EOF on it means every process that could be the guest
// (or a child of it) is gone -- no pids to chase across a pid namespace.

#include "harness.hpp"

#include <cstring>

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

#if defined(__linux__)
namespace {

// The supervisor: spawn the box, say whether it started, then just exist.
[[noreturn]] void supervise(const Plan& plan, int box_stdout, int ready_fd, const char* secs) {
    const char* argv[] = {"/usr/bin/sleep", secs, nullptr};
    const char* envp[] = {nullptr};
    Command cmd{"/usr/bin/sleep", argv, envp};
    cmd.stdout_fd = box_stdout;
    auto sp = spawn(plan, cmd);
    ::close(box_stdout);
    const char ok = sp ? 'y' : 'n';
    (void)!::write(ready_fd, &ok, 1);
    for (;;) ::pause();
}

// 0 = the box's stdout reached EOF within `ms`.
int box_gone(int rd, int ms) {
    pollfd p{rd, POLLIN, 0};
    if (::poll(&p, 1, ms) <= 0) return 1;
    char b;
    return ::read(rd, &b, 1) == 0 ? 0 : 2;
}

// Run one supervisor + box under `policy`; kill -9 the supervisor; report
// whether the box followed within `wait_ms`. -1 = could not set the case up.
int orphan_after_kill(const Policy<Sealed>& policy, const HostCapabilities& host,
                      const char* secs = "60", int wait_ms = 5000) {
    auto c = compile(policy, host);
    if (!c) return -1;
    int out[2], ready[2];
    if (::pipe2(out, O_CLOEXEC) != 0 || ::pipe2(ready, O_CLOEXEC) != 0) return -1;
    const pid_t sup = ::fork();
    if (sup < 0) return -1;
    if (sup == 0) {
        ::close(out[0]);
        ::close(ready[0]);
        supervise(c->plan, out[1], ready[1], secs);
    }
    ::close(out[1]);
    ::close(ready[1]);
    char started = 'n';
    pollfd rp{ready[0], POLLIN, 0};
    if (::poll(&rp, 1, 10'000) > 0) (void)!::read(ready[0], &started, 1);
    ::close(ready[0]);

    int verdict = -1;
    if (started == 'y') {
        // alive while its supervisor is: the control, or the kill proves nothing
        const bool alive = box_gone(out[0], 300) != 0;
        ::kill(sup, SIGKILL);
        int st = 0;
        ::waitpid(sup, &st, 0);
        verdict = alive ? box_gone(out[0], wait_ms) : -1;
    } else {
        ::kill(sup, SIGKILL);
        int st = 0;
        ::waitpid(sup, &st, 0);
    }
    ::close(out[0]);
    return verdict;
}

Policy<Draft> base() {
    auto d = Policy<Draft>{};
    d = std::move(d).ro_bind("/usr", "/usr");
    for (const char* p : {"/lib", "/lib64", "/bin"}) d = std::move(d).bind_try(p, p);
    return std::move(d).syscall_profile(profiles::compiler());
}

}  // namespace
#endif

int main() {
#if defined(__linux__)
    const auto host = probe_host();
    if (!host.seccomp && host.landlock_abi == 0) return skip("lifeline_test");

    // with whatever this host has (namespaces, where it has them)
    {
        const int r = orphan_after_kill(base().new_session().die_with_parent().seal(), host);
        if (r == 1) std::fprintf(stderr, "  the box outlived its supervisor\n");
        CHECK(r == 0);
    }
    // and with none: no pid namespace whose pid 1 could take the rest along
    {
        auto bare = host;
        bare.user_namespaces = bare.mount_namespaces = bare.pid_namespaces =
            bare.net_namespaces = bare.uts_namespaces = bare.ipc_namespaces =
            bare.cgroup_namespaces = false;
        if (bare.landlock_abi > 0) {
            const int r = orphan_after_kill(base().new_session().die_with_parent().seal(), bare);
            if (r == 1) std::fprintf(stderr, "  (no namespaces) the box outlived its supervisor\n");
            CHECK(r == 0);
        }
    }
    // a policy that did NOT ask stays up: the lifeline is opt-in, and a
    // library user may want a box that outlives the process that made it.
    // (a short sleep, so the survivor is gone soon after the test.)
    {
        const int r = orphan_after_kill(base().new_session().seal(), host, "5", 1500);
        CHECK(r == 1);
    }
#endif
    return finish("lifeline_test");
}
