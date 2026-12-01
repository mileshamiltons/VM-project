#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cstdint>
#include <iomanip>
#include <iostream>
#include <list>
#include <memory>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include <sys/ptrace.h>
#include <sys/types.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>

enum class PolicyType {
    FIFO,
    LRU,
    CLOCK,
    LFU
};

class ReplacementPolicy {
public:
    explicit ReplacementPolicy(std::size_t frame_count) : capacity(frame_count) {}
    virtual ~ReplacementPolicy() = default;

    // Returns true when the referenced page was not resident.
    virtual bool access(unsigned long long page) = 0;

protected:
    std::size_t capacity;
};

class FIFOPolicy : public ReplacementPolicy {
public:
    using ReplacementPolicy::ReplacementPolicy;

    bool access(unsigned long long page) override {
        if (resident.find(page) != resident.end()) {
            return false;
        }

        if (pages.size() == capacity) {
            resident.erase(pages.front());
            pages.pop_front();
        }

        pages.push_back(page);
        resident.insert(page);
        return true;
    }

private:
    std::list<unsigned long long> pages;
    std::unordered_set<unsigned long long> resident;
};

class LRUPolicy : public ReplacementPolicy {
public:
    using ReplacementPolicy::ReplacementPolicy;

    bool access(unsigned long long page) override {
        auto found = positions.find(page);

        if (found != positions.end()) {
            pages.erase(found->second);
            pages.push_front(page);
            positions[page] = pages.begin();
            return false;
        }

        if (pages.size() == capacity) {
            unsigned long long least_recent = pages.back();
            pages.pop_back();
            positions.erase(least_recent);
        }

        pages.push_front(page);
        positions[page] = pages.begin();
        return true;
    }

private:
    std::list<unsigned long long> pages; // Most recently used page is at the front.
    std::unordered_map<unsigned long long,
                       std::list<unsigned long long>::iterator> positions;
};

class ClockPolicy : public ReplacementPolicy {
public:
    using ReplacementPolicy::ReplacementPolicy;

    bool access(unsigned long long page) override {
        for (std::size_t i = 0; i < pages.size(); ++i) {
            if (pages[i] == page) {
                referenced[i] = true;
                return false;
            }
        }

        if (pages.size() < capacity) {
            pages.push_back(page);
            referenced.push_back(true);
            return true;
        }

        while (referenced[hand]) {
            referenced[hand] = false;
            hand = (hand + 1) % capacity;
        }

        pages[hand] = page;
        referenced[hand] = true;
        hand = (hand + 1) % capacity;
        return true;
    }

private:
    std::vector<unsigned long long> pages;
    std::vector<bool> referenced;
    std::size_t hand = 0;
};

class LFUPolicy : public ReplacementPolicy {
public:
    using ReplacementPolicy::ReplacementPolicy;

    bool access(unsigned long long page) override {
        auto found = pages.find(page);

        if (found != pages.end()) {
            ++found->second.frequency;
            return false;
        }

        if (pages.size() == capacity) {
            auto victim = pages.begin();

            for (auto it = pages.begin(); it != pages.end(); ++it) {
                if (it->second.frequency < victim->second.frequency ||
                    (it->second.frequency == victim->second.frequency &&
                     it->second.loaded_at < victim->second.loaded_at)) {
                    victim = it;
                }
            }

            pages.erase(victim);
        }

        PageInfo info;
        info.frequency = 1;
        info.loaded_at = next_load_time++;
        pages[page] = info;
        return true;
    }

private:
    struct PageInfo {
        unsigned long long frequency;
        unsigned long long loaded_at;
    };

    std::unordered_map<unsigned long long, PageInfo> pages;
    unsigned long long next_load_time = 0;
};

struct Options {
    PolicyType policy = PolicyType::FIFO;
    std::size_t frame_count = 10;
    bool verbose = false;
    bool quiet = false;
    int command_index = -1;
};

static void print_usage(const char* program) {
    std::cerr
        << "Usage: " << program
        << " [-p fifo|lru|clock|lfu] [-n frames] [-v | -q] command [args...]\n"
        << "  -p POLICY  Select the page replacement policy (default: fifo)\n"
        << "  -n N       Set the number of page frames (default: 10)\n"
        << "  -v         Print every traced instruction address\n"
        << "  -q         Print page-fault notifications and the final summary only\n";
}

static bool parse_options(int argc, char* argv[], Options& options) {
    int i = 1;

    while (i < argc) {
        std::string arg = argv[i];

        if (arg == "--") {
            ++i;
            break;
        }

        if (arg == "-v") {
            options.verbose = true;
            ++i;
        } else if (arg == "-q") {
            options.quiet = true;
            ++i;
        } else if (arg == "-p") {
            if (i + 1 >= argc) {
                std::cerr << "Error: -p requires a policy name.\n";
                return false;
            }

            std::string name = argv[i + 1];
            if (name == "fifo") {
                options.policy = PolicyType::FIFO;
            } else if (name == "lru") {
                options.policy = PolicyType::LRU;
            } else if (name == "clock") {
                options.policy = PolicyType::CLOCK;
            } else if (name == "lfu") {
                options.policy = PolicyType::LFU;
            } else {
                std::cerr << "Error: unknown policy '" << name << "'.\n";
                return false;
            }

            i += 2;
        } else if (arg == "-n") {
            if (i + 1 >= argc) {
                std::cerr << "Error: -n requires a positive integer.\n";
                return false;
            }

            char* end = nullptr;
            errno = 0;
            unsigned long value = std::strtoul(argv[i + 1], &end, 10);

            if (errno != 0 || end == argv[i + 1] || *end != '\0' || value == 0) {
                std::cerr << "Error: frame count must be a positive integer.\n";
                return false;
            }

            options.frame_count = static_cast<std::size_t>(value);
            i += 2;
        } else if (!arg.empty() && arg[0] == '-') {
            std::cerr << "Error: unknown vmtrace option '" << arg
                      << "'. Put tracee options after the command name.\n";
            return false;
        } else {
            break;
        }
    }

    if (i >= argc) {
        std::cerr << "Error: missing command to trace.\n";
        return false;
    }

    options.command_index = i;
    return true;
}

static std::unique_ptr<ReplacementPolicy>
make_policy(PolicyType type, std::size_t frame_count) {
    switch (type) {
        case PolicyType::FIFO:
            return std::unique_ptr<ReplacementPolicy>(new FIFOPolicy(frame_count));
        case PolicyType::LRU:
            return std::unique_ptr<ReplacementPolicy>(new LRUPolicy(frame_count));
        case PolicyType::CLOCK:
            return std::unique_ptr<ReplacementPolicy>(new ClockPolicy(frame_count));
        case PolicyType::LFU:
            return std::unique_ptr<ReplacementPolicy>(new LFUPolicy(frame_count));
    }

    return nullptr;
}

static bool wait_for_child(pid_t child, int& status) {
    while (true) {
        pid_t result = waitpid(child, &status, 0);

        if (result == child) {
            return true;
        }

        if (result == -1 && errno == EINTR) {
            continue;
        }

        if (result == -1) {
            std::perror("waitpid");
        }
        return false;
    }
}

static void print_summary(std::size_t frames,
                          unsigned long long references,
                          unsigned long long faults) {
    double percentage = references == 0
        ? 0.0
        : (static_cast<double>(faults) / static_cast<double>(references)) * 100.0;

    std::cout << "Page Allocation: " << frames
              << ", RefCount: " << references
              << ", Page Faults: " << faults
              << " (" << std::fixed << std::setprecision(4)
              << percentage << "%)\n";
}

static int trace_program(const Options& options, char* argv[]) {
    pid_t child = fork();

    if (child == -1) {
        std::perror("fork");
        return 1;
    }

    if (child == 0) {
        if (ptrace(PTRACE_TRACEME, 0, nullptr, nullptr) == -1) {
            std::perror("ptrace(PTRACE_TRACEME)");
            _exit(127);
        }

        raise(SIGSTOP);
        execvp(argv[options.command_index], &argv[options.command_index]);

        std::perror("execvp");
        _exit(127);
    }

    int status = 0;

    // The child's SIGSTOP lets the parent configure tracing before exec().
    if (!wait_for_child(child, status) || !WIFSTOPPED(status)) {
        std::cerr << "Error: child did not enter the initial tracing stop.\n";
        return 1;
    }

    long trace_options = PTRACE_O_TRACEEXEC;
#ifdef PTRACE_O_EXITKILL
    trace_options |= PTRACE_O_EXITKILL;
#endif

    if (ptrace(PTRACE_SETOPTIONS, child, nullptr,
               reinterpret_cast<void*>(trace_options)) == -1) {
        std::perror("ptrace(PTRACE_SETOPTIONS)");
        kill(child, SIGKILL);
        waitpid(child, nullptr, 0);
        return 1;
    }

    // Continue until execve succeeds. The exec event marks the beginning
    // of the target program, rather than tracing the child's setup code.
    if (ptrace(PTRACE_CONT, child, nullptr, nullptr) == -1) {
        std::perror("ptrace(PTRACE_CONT)");
        kill(child, SIGKILL);
        waitpid(child, nullptr, 0);
        return 1;
    }

    bool reached_exec = false;

    while (wait_for_child(child, status)) {
        if (WIFEXITED(status)) {
            std::cerr << "Error: target exited before exec tracing began (status "
                      << WEXITSTATUS(status) << ").\n";
            return WEXITSTATUS(status);
        }

        if (WIFSIGNALED(status)) {
            std::cerr << "Error: target was terminated before exec tracing began.\n";
            return 1;
        }

        if (WIFSTOPPED(status)) {
            unsigned int event = static_cast<unsigned int>(status) >> 16;
            if (event == PTRACE_EVENT_EXEC) {
                reached_exec = true;
                break;
            }

            int signal_number = WSTOPSIG(status);
            if (ptrace(PTRACE_CONT, child, nullptr,
                       reinterpret_cast<void*>(static_cast<intptr_t>(signal_number))) == -1) {
                std::perror("ptrace(PTRACE_CONT while waiting for exec)");
                kill(child, SIGKILL);
                waitpid(child, nullptr, 0);
                return 1;
            }
        }
    }

    if (!reached_exec) {
        std::cerr << "Error: could not reach the target's exec event.\n";
        return 1;
    }

    // The first single-step out of the exec event stop traps on the return
    // to user space without executing an instruction. Consume it here so the
    // entry-point instruction is not counted twice.
    if (ptrace(PTRACE_SINGLESTEP, child, nullptr, nullptr) == -1 ||
        !wait_for_child(child, status) || !WIFSTOPPED(status)) {
        std::cerr << "Error: could not step past the exec event.\n";
        kill(child, SIGKILL);
        waitpid(child, nullptr, 0);
        return 1;
    }

    long page_size = sysconf(_SC_PAGESIZE);
    if (page_size <= 0) {
        std::cerr << "Error: could not determine system page size.\n";
        kill(child, SIGKILL);
        waitpid(child, nullptr, 0);
        return 1;
    }

    std::unique_ptr<ReplacementPolicy> policy =
        make_policy(options.policy, options.frame_count);

    unsigned long long references = 0;
    unsigned long long faults = 0;
    unsigned long long previous_page = 0;
    bool have_previous_page = false;
    int signal_to_deliver = 0;

    while (true) {
        struct user_regs_struct registers;

        if (ptrace(PTRACE_GETREGS, child, nullptr, &registers) == -1) {
            if (errno == ESRCH) {
                break;
            }
            std::perror("ptrace(PTRACE_GETREGS)");
            kill(child, SIGKILL);
            waitpid(child, nullptr, 0);
            return 1;
        }

        // Read RIP before stepping so this is the address of the instruction
        // that is about to execute.
        unsigned long long address =
            static_cast<unsigned long long>(registers.rip);
        unsigned long long page =
            address / static_cast<unsigned long long>(page_size);

        ++references;
        bool page_fault = policy->access(page);
        if (page_fault) {
            ++faults;
        }

        bool page_changed = !have_previous_page || page != previous_page;

        if (options.quiet) {
            if (page_fault) {
                std::cout << "Page Fault #" << faults << " at "
                          << std::hex << page << std::dec << '\n';
            }
        } else if (options.verbose || page_changed) {
            std::cout << '[' << references << '/' << faults << "] at "
                      << std::hex << address;

            if (page_changed) {
                std::cout << " Page " << page;
            }

            std::cout << std::dec << '\n';
        }

        previous_page = page;
        have_previous_page = true;

        if (ptrace(PTRACE_SINGLESTEP, child, nullptr,
                   reinterpret_cast<void*>(static_cast<intptr_t>(signal_to_deliver))) == -1) {
            if (errno == ESRCH) {
                break;
            }
            std::perror("ptrace(PTRACE_SINGLESTEP)");
            kill(child, SIGKILL);
            waitpid(child, nullptr, 0);
            return 1;
        }

        signal_to_deliver = 0;

        if (!wait_for_child(child, status)) {
            kill(child, SIGKILL);
            waitpid(child, nullptr, 0);
            return 1;
        }

        if (WIFEXITED(status) || WIFSIGNALED(status)) {
            break;
        }

        if (!WIFSTOPPED(status)) {
            continue;
        }

        int stop_signal = WSTOPSIG(status);
        unsigned int event = static_cast<unsigned int>(status) >> 16;

        // SIGTRAP is the normal single-step notification. Other signals
        // are passed back to the tracee on the next single-step request.
        if (stop_signal != SIGTRAP && event == 0) {
            signal_to_deliver = stop_signal;
        }
    }

    print_summary(options.frame_count, references, faults);
    return 0;
}

int main(int argc, char* argv[]) {
    Options options;

    if (!parse_options(argc, argv, options)) {
        print_usage(argv[0]);
        return 1;
    }

    return trace_program(options, argv);
}
