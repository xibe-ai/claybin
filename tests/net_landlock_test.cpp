// net_landlock_test -- network walls on a host with NO network namespace.
//
// Two promises have to survive the loss of a netns (Ubuntu 24.04's AppArmor
// default denies the user namespace a netns needs):
//
//   * "no network"    -> landlock net handles TCP (and UDP on abi 10+) and
//                        grants nothing.
//   * "only via proxy" -> landlock grants TCP connect to the supervisor's
//                        host-loopback proxy port and nothing else.
//
// and in both, ICMP ping sockets (outside landlock's net model) are refused
// by seccomp. Plan checks run everywhere; live connects run when this process
// genuinely cannot create a user namespace (CI: bwrap --disable-userns).

#include "harness.hpp"

#include <cstring>
#include <string>

#if defined(__linux__)
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/un.h>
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

// 0 = the attempt SUCCEEDED.
int try_tcp(std::uint16_t port) {
    const int s = ::socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) return 1;
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    const int rc = ::connect(s, reinterpret_cast<sockaddr*>(&a), sizeof a);
    ::close(s);
    return rc == 0 ? 0 : 1;
}
int try_udp() {
    const int s = ::socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) return 1;
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons(9);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    const auto rc = ::sendto(s, "x", 1, 0, reinterpret_cast<sockaddr*>(&a), sizeof a);
    ::close(s);
    return rc == 1 ? 0 : 1;
}
int try_ping() {
    const int s = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP);
    if (s < 0) return 1;
    ::close(s);
    return 0;
}
// the type register as libc really passes it: the flags ride above the type.
int try_udp_flags() {
    const int s = ::socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (s < 0) return 1;
    ::close(s);
    return 0;
}
int try_unix(const char* path) {
    const int s = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (s < 0) return 1;
    sockaddr_un a{};
    a.sun_family = AF_UNIX;
    std::strncpy(a.sun_path, path, sizeof a.sun_path - 1);
    const int rc = ::connect(s, reinterpret_cast<sockaddr*>(&a), sizeof a);
    ::close(s);
    return rc == 0 ? 0 : 1;
}
// both ends are the guest's own, so this must keep working (git, ssh, node).
int try_socketpair() {
    int sv[2];
    if (::socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return 1;
    ::close(sv[0]);
    ::close(sv[1]);
    return 42;
}
// a temp dir used as one: a file, a fifo and a symlink, made and removed.
int try_scratch(const char* dir) {
    const std::string d{dir};
    const std::string f = d + "/f", ff = d + "/ff", l = d + "/l";
    const int fd = ::open(f.c_str(), O_CREAT | O_WRONLY | O_CLOEXEC, 0600);
    if (fd < 0) return 1;
    ::close(fd);
    if (::mkfifo(ff.c_str(), 0600) != 0) return 2;
    if (::symlink("/usr", l.c_str()) != 0) return 3;
    ::unlink(f.c_str());
    ::unlink(ff.c_str());
    ::unlink(l.c_str());
    return 42;
}
// 0 = opened for writing.
int try_open_rw(const char* path) {
    const int fd = ::open(path, O_RDWR | O_NOCTTY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return 1;
    ::close(fd);
    return 0;
}

// landlock's TCP rules do not see an MPTCP socket; the filter must refuse it.
int try_mptcp() {
    const int s = ::socket(AF_INET, SOCK_STREAM, 262 /* IPPROTO_MPTCP */);
    if (s < 0) return 1;
    ::close(s);
    return 0;
}

int run_attack(const char* name, std::uint16_t open_port, std::uint16_t other_port,
               const char* path) {
    if (!std::strcmp(name, "tcp_proxy")) return try_tcp(open_port) == 0 ? 42 : 1;   // control
    if (!std::strcmp(name, "tcp_other")) return try_tcp(other_port);
    if (!std::strcmp(name, "udp")) return try_udp();
    if (!std::strcmp(name, "udp_flags")) return try_udp_flags();
    if (!std::strcmp(name, "ping")) return try_ping();
    if (!std::strcmp(name, "mptcp")) return try_mptcp();
    if (!std::strcmp(name, "unix")) return try_unix(path);
    if (!std::strcmp(name, "socketpair")) return try_socketpair();
    if (!std::strcmp(name, "scratch")) return try_scratch(path);
    if (!std::strcmp(name, "open_rw")) return try_open_rw(path);
    return 3;
}

int listener(std::uint16_t& port) {
    const int s = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t len = sizeof a;
    ::bind(s, reinterpret_cast<sockaddr*>(&a), sizeof a);
    ::listen(s, 16);
    ::getsockname(s, reinterpret_cast<sockaddr*>(&a), &len);
    port = ntohs(a.sin_port);
    return s;
}

HostCapabilities no_netns(HostCapabilities h) {
    h.user_namespaces = h.mount_namespaces = h.pid_namespaces = h.net_namespaces =
        h.uts_namespaces = h.ipc_namespaces = h.cgroup_namespaces = false;
    return h;
}

Policy<Draft> base(const std::string& self_dir) {
    auto d = Policy<Draft>{};
    d = std::move(d).ro_bind("/usr", "/usr");
    for (const char* p : {"/lib", "/lib64", "/bin"}) d = std::move(d).bind_try(p, p);
    d = std::move(d).ro_bind(self_dir, self_dir);
    return d;
}

int attack(const Compiled& c, const char* self, const char* name, std::uint16_t a,
           std::uint16_t b, const char* path = "") {
    const std::string pa = std::to_string(a), pb = std::to_string(b);
    const char* argv[] = {self, "attack", name, pa.c_str(), pb.c_str(), path, nullptr};
    const char* envp[] = {nullptr};
    Command cmd{self, argv, envp};
    auto sp = spawn(c.plan, cmd);
    if (!sp) return -1;
    int st = 0;
    ::waitpid(sp->pid, &st, 0);
    if (sp->pidfd >= 0) ::close(sp->pidfd);
    return WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
}

}  // namespace

#endif

int main(int argc, char** argv) {
#if defined(__linux__)
    if (argc >= 5 && !std::strcmp(argv[1], "attack"))
        // _exit, not return: the sandboxed attacker must not run atexit hooks.
        // under ASan, LeakSanitizer's exit-time scan needs ptrace + /proc, which
        // the sandbox (rightly) denies, and it replaces our exit code with its own.
        _exit(run_attack(argv[2], static_cast<std::uint16_t>(std::atoi(argv[3])),
                         static_cast<std::uint16_t>(std::atoi(argv[4])),
                         argc >= 6 ? argv[5] : ""));
    const auto real = probe_host();
    if (real.landlock_abi < 4) return skip("net_landlock_test", "landlock net needs abi 4");
    char self[4096]{};
    if (::readlink("/proc/self/exe", self, sizeof self - 1) <= 0)
        return skip("net_landlock_test", "no /proc/self/exe");
    std::string self_dir{self};
    self_dir.resize(self_dir.rfind('/'));

    std::uint16_t proxy_port = 0, other_port = 0;
    const int lp = listener(proxy_port);
    const int lo = listener(other_port);

    auto proxied = [&](const HostCapabilities& h) {
        auto d = base(self_dir);
        d = std::move(d).connect("", 0).proxied_netns(3128).host_proxy_fallback(proxy_port);
        d = std::move(d).syscall_profile(profiles::compiler_with_network());
        return compile(std::move(d).seal(), h);
    };
    auto offline = [&](const HostCapabilities& h) {
        auto d = base(self_dir);
        d = std::move(d).syscall_profile(profiles::compiler_with_network());
        return compile(std::move(d).seal(), h);
    };

    // ---- plan: what the report claims on a modelled no-netns host ----------
    {
        auto c = proxied(no_netns(real));
        CHECK(c.has_value());
        if (c) {
            const std::string m = c->guarantees.mechanism(CapId::net_isolation);
            CHECK(m.find("one port, any address") != std::string::npos);
            // never `strong`: a landlock net rule names a port, not a host,
            // so the guest reaches that port number anywhere.
            CHECK(c->guarantees.strength(CapId::net_isolation) == Enforcement::partial);
        }
        auto o = offline(no_netns(real));
        CHECK(o.has_value());
        if (o) {
            const std::string m = o->guarantees.mechanism(CapId::net_isolation);
            CHECK(m.find("no tcp") != std::string::npos);
        }
        // landlock too old for net: the proxy fallback must REFUSE, never
        // quietly share the host network.
        auto old = no_netns(real);
        old.landlock_abi = 3;
        CHECK(!proxied(old).has_value());
    }

    // ---- live, on a MODELLED older kernel ----------------------------------
    //
    // No namespaces and landlock abi 4: Ubuntu 24.04 as shipped. A ruleset
    // for an older abi runs on a newer kernel and mediates only what that
    // abi knew, so the plan for that host can be spawned HERE and its child
    // attacked for real. Below abi 9 landlock does not see a connect() to a
    // pathname unix socket, and below 10 it does not see UDP; the syscall
    // filter has to refuse both, or the session bus (and `systemd-run
    // --user` behind it) is one connect away.
    {
        const std::string sock = self_dir + "/net_landlock_probe.sock";
        ::unlink(sock.c_str());
        const int us = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        sockaddr_un ua{};
        ua.sun_family = AF_UNIX;
        std::strncpy(ua.sun_path, sock.c_str(), sizeof ua.sun_path - 1);
        const bool listening = us >= 0 && sock.size() < sizeof ua.sun_path
            && ::bind(us, reinterpret_cast<sockaddr*>(&ua), sizeof ua) == 0
            && ::listen(us, 8) == 0;
        CHECK(listening);

        auto old = no_netns(real);
        old.landlock_abi = 4;
        for (const bool with_proxy : {true, false}) {
            auto c = with_proxy ? proxied(old) : offline(old);
            CHECK(c.has_value());
            if (!c || !listening) continue;
            CHECK(c->guarantees.strength(CapId::net_isolation)
                  == (with_proxy ? Enforcement::partial : Enforcement::strong));
            CHECK(std::string{c->guarantees.mechanism(CapId::net_isolation)}
                      .find("no datagram sockets") != std::string::npos);
            if (with_proxy)   // the control: the box does reach its one route
                CHECK(attack(*c, self, "tcp_proxy", proxy_port, other_port) == 42);
            CHECK(attack(*c, self, "socketpair", proxy_port, other_port) == 42);
            CHECK(attack(*c, self, "unix", proxy_port, other_port, sock.c_str()) == 1);
            CHECK(attack(*c, self, "udp", proxy_port, other_port) == 1);
            CHECK(attack(*c, self, "udp_flags", proxy_port, other_port) == 1);
            CHECK(attack(*c, self, "mptcp", proxy_port, other_port) == 1);
        }
        // The attack is real: the same host and the same connect, with unix
        // sockets asked for, gets through -- landlock at abi 4 is not what
        // stopped it above.
        if (listening) {
            auto d = base(self_dir);
            d = std::move(d).connect("", 0).proxied_netns(3128).host_proxy_fallback(proxy_port)
                    .unix_sockets();
            d = std::move(d).syscall_profile(profiles::compiler_with_network());
            auto c = compile(std::move(d).seal(), old);
            CHECK(c.has_value());
            if (c) CHECK(attack(*c, self, "unix", proxy_port, other_port, sock.c_str()) == 0);
        }
        if (us >= 0) ::close(us);
        ::unlink(sock.c_str());
    }

    // ---- live: the host's /tmp and /dev, standing in for private ones ------
    //
    // Without a mount namespace a tmpfs is "you may write in that directory"
    // and a /dev allowlist is the host's /dev. Run before the stand-ins were
    // narrowed: a boxed command connected to a tmux server's socket in /tmp
    // and had it run a command outside every wall, and opened another
    // terminal's /dev/pts/N for writing. Landlock sees a unix connect from
    // abi 9, so the socket half is asserted there; the device half holds on
    // every abi.
    {
        char scratch[] = "/tmp/clay-scratch-XXXXXX";
        const bool have_dir = ::mkdtemp(scratch) != nullptr;
        CHECK(have_dir);
        const std::string sock = std::string{scratch} + "/daemon.sock";
        const int us = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        sockaddr_un ua{};
        ua.sun_family = AF_UNIX;
        std::strncpy(ua.sun_path, sock.c_str(), sizeof ua.sun_path - 1);
        const bool listening = have_dir && us >= 0
            && ::bind(us, reinterpret_cast<sockaddr*>(&ua), sizeof ua) == 0
            && ::listen(us, 8) == 0;
        CHECK(listening);
        // somebody else's terminal: a pty this process holds.
        const int ptm = ::posix_openpt(O_RDWR | O_NOCTTY | O_CLOEXEC);
        const char* pts = (ptm >= 0 && ::grantpt(ptm) == 0 && ::unlockpt(ptm) == 0)
            ? ::ptsname(ptm) : nullptr;
        const std::string pts_path = pts ? pts : "";

        auto d = base(self_dir);
        d = std::move(d).dev_fs("/dev").tmpfs(scratch);
        d = std::move(d).syscall_profile(profiles::compiler_with_network());
        auto c = compile(std::move(d).seal(), no_netns(real));
        CHECK(c.has_value());
        if (c && listening) {
            // the controls: the directory is still a temp dir, /dev/null a sink
            CHECK(attack(*c, self, "scratch", 0, 0, scratch) == 42);
            CHECK(attack(*c, self, "open_rw", 0, 0, "/dev/null") == 0);
            if (real.landlock_abi >= 9)
                CHECK(attack(*c, self, "unix", 0, 0, sock.c_str()) == 1);
            if (!pts_path.empty())
                CHECK(attack(*c, self, "open_rw", 0, 0, pts_path.c_str()) == 1);
        }
        if (ptm >= 0) ::close(ptm);
        if (us >= 0) ::close(us);
        ::unlink(sock.c_str());
        if (have_dir) ::rmdir(scratch);
    }

    // ---- live, only where there genuinely is no netns ----------------------
    if (real.net_namespaces) {
        std::fprintf(stderr, "  (live attacks skipped: this host has network namespaces)\n");
    } else {
        auto c = proxied(real);
        CHECK(c.has_value());
        if (c) {
            CHECK(attack(*c, self, "tcp_proxy", proxy_port, other_port) == 42);
            CHECK(attack(*c, self, "tcp_other", proxy_port, other_port) == 1);
            if (real.landlock_abi >= 10)
                CHECK(attack(*c, self, "udp", proxy_port, other_port) == 1);
            CHECK(attack(*c, self, "ping", proxy_port, other_port) == 1);
        }
        auto o = offline(real);
        CHECK(o.has_value());
        if (o) {
            CHECK(attack(*o, self, "tcp_other", proxy_port, other_port) == 1);
            CHECK(attack(*o, self, "tcp_proxy", proxy_port, other_port) == 1);
            if (real.landlock_abi >= 10)
                CHECK(attack(*o, self, "udp", proxy_port, other_port) == 1);
            CHECK(attack(*o, self, "ping", proxy_port, other_port) == 1);
        }
    }
    ::close(lp);
    ::close(lo);
#else
    (void)argc;
    (void)argv;
#endif
    return finish("net_landlock_test");
}
